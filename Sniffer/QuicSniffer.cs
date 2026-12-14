using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace SNIProxy2Socks.Sniffer;

/// <summary>
/// 解密后的 QUIC CRYPTO 帧片段。
/// </summary>
public readonly record struct QuicCryptoFragment(int Offset, byte[] Data);

/// <summary>
/// QUIC Initial 包嗅探结果。
/// </summary>
public readonly record struct QuicSniffOutput(
    SniffResult SniffResult,
    byte[]? Dcid,
    List<QuicCryptoFragment>? CryptoFragments);

/// <summary>
/// QUIC Initial 包解密与 TLS ClientHello SNI 嗅探器（参考 mihomo QUIC Sniffer）。
/// 支持 QUIC v1 (RFC 9001)、QUIC v2 (RFC 9369) 与 draft-29，以及多 Initial 包分片重组。
/// </summary>
public static class QuicSniffer
{
    public const uint Version1 = 0x00000001;
    public const uint Version2 = 0x6b3343cf;
    public const uint VersionDraft29 = 0xff00001d;

    private const int MaxCryptoAssembleBytes = 16384;

    private static ReadOnlySpan<byte> SaltV1 =>
        [0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a];

    private static ReadOnlySpan<byte> SaltV2 =>
        [0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9];

    private static ReadOnlySpan<byte> SaltDraft29 =>
        [0xaf, 0xbf, 0xec, 0x28, 0x99, 0x93, 0xd2, 0x4c, 0x9e, 0x97, 0x86, 0xf1, 0x9c, 0x61, 0x11, 0xe0, 0x43, 0x90, 0xa8, 0x99];

    /// <summary>
    /// 快速判断是否为 QUIC Long Header Initial 包（不解密）。
    /// </summary>
    public static bool LooksLikeInitialPacket(ReadOnlySpan<byte> datagram)
    {
        if (datagram.Length < 12)
        {
            return false;
        }

        byte b0 = datagram[0];
        if ((b0 & 0xC0) != 0xC0)
        {
            return false;
        }

        uint version = BinaryPrimitives.ReadUInt32BigEndian(datagram.Slice(1, 4));
        return IsInitialPacketType(b0, version);
    }

    public static SniffResult Sniff(ReadOnlySpan<byte> datagram)
    {
        return SniffWithFragments(datagram).SniffResult;
    }

    public static QuicSniffOutput SniffWithFragments(ReadOnlySpan<byte> datagram)
    {
        if (!LooksLikeInitialPacket(datagram))
        {
            return new QuicSniffOutput(SniffResult.NotMatch(), null, null);
        }

        List<QuicCryptoFragment>? allFragments = null;
        byte[]? firstDcid = null;

        int offset = 0;
        while (offset + 12 <= datagram.Length)
        {
            ReadOnlySpan<byte> slice = datagram[offset..];
            byte b0 = slice[0];
            if ((b0 & 0xC0) != 0xC0)
            {
                break;
            }

            uint version = BinaryPrimitives.ReadUInt32BigEndian(slice.Slice(1, 4));
            if (!TryGetVersionParams(version, out _, out _, out _, out _))
            {
                break;
            }

            int pos = 5;
            if (pos >= slice.Length)
            {
                break;
            }

            int dcidLen = slice[pos++];
            if (dcidLen > 20 || pos + dcidLen >= slice.Length)
            {
                break;
            }
            ReadOnlySpan<byte> dcid = slice.Slice(pos, dcidLen);
            pos += dcidLen;

            int scidLen = slice[pos++];
            if (scidLen > 20 || pos + scidLen > slice.Length)
            {
                break;
            }
            pos += scidLen;

            if (!IsInitialPacketType(b0, version))
            {
                // 非 Initial 的合并包：如果只是跳过长度尝试后续包（或直接结束）
                break;
            }

            if (!TryReadVarInt(slice, ref pos, out ulong tokenLen))
            {
                break;
            }
            if (tokenLen > (ulong)(slice.Length - pos))
            {
                break;
            }
            pos += (int)tokenLen;

            if (!TryReadVarInt(slice, ref pos, out ulong packetLen))
            {
                break;
            }
            if (packetLen < 20 || packetLen > (ulong)(slice.Length - pos))
            {
                break;
            }

            int pnOffset = pos;
            int packetEnd = pnOffset + (int)packetLen;

            if (TryDecryptInitialPacket(
                slice[..packetEnd],
                version,
                dcid,
                pnOffset,
                out byte[]? plaintext,
                out int plaintextLen))
            {
                try
                {
                    firstDcid ??= dcid.ToArray();
                    allFragments ??= [];
                    ParseCryptoFrames(plaintext.AsSpan(0, plaintextLen), allFragments);
                }
                finally
                {
                    if (plaintext is not null)
                    {
                        ArrayPool<byte>.Shared.Return(plaintext);
                    }
                }
            }

            offset += packetEnd;
        }

        if (allFragments is null || allFragments.Count == 0)
        {
            return new QuicSniffOutput(SniffResult.NotMatch(), firstDcid, null);
        }

        // 检查单一/合并 datagram 内的 CRYPTO 片段是否已足以提取 SNI
        var assembler = new QuicCryptoAssembler();
        foreach (QuicCryptoFragment frag in allFragments)
        {
            assembler.Add(frag);
        }

        SniffResult result = assembler.TrySniff();
        return new QuicSniffOutput(result, firstDcid, allFragments);
    }

    private static bool TryDecryptInitialPacket(
        ReadOnlySpan<byte> packet,
        uint version,
        ReadOnlySpan<byte> dcid,
        int pnOffset,
        out byte[]? plaintextBuffer,
        out int plaintextLen)
    {
        plaintextBuffer = null;
        plaintextLen = 0;

        // 样本位于 pnOffset + 4，长度为 16 字节
        if (pnOffset + 4 + 16 > packet.Length)
        {
            return false;
        }

        DeriveInitialKeys(
            version,
            dcid,
            out _,
            out _,
            out byte[] key,
            out byte[] iv,
            out byte[] hp);

        ReadOnlySpan<byte> sample = packet.Slice(pnOffset + 4, 16);
        Span<byte> mask = stackalloc byte[16];
        using (Aes aes = Aes.Create())
        {
            aes.Key = hp;
            aes.EncryptEcb(sample, mask, PaddingMode.None);
        }

        // Long Header 仅保护首字节低 4 位
        byte firstByte = (byte)(packet[0] ^ (mask[0] & 0x0F));
        int pnLen = (firstByte & 0x03) + 1;
        if (pnOffset + pnLen + 16 > packet.Length)
        {
            return false;
        }

        // 构造未受保护的 AAD 并还原 Packet Number
        int headerLen = pnOffset + pnLen;
        byte[] aad = ArrayPool<byte>.Shared.Rent(headerLen);
        try
        {
            packet[..pnOffset].CopyTo(aad);
            aad[0] = firstByte;

            ulong packetNumber = 0;
            for (int i = 0; i < pnLen; i++)
            {
                byte pnByte = (byte)(packet[pnOffset + i] ^ mask[1 + i]);
                aad[pnOffset + i] = pnByte;
                packetNumber = (packetNumber << 8) | pnByte;
            }

            Span<byte> nonce = stackalloc byte[12];
            iv.CopyTo(nonce);
            Span<byte> pnBigEndian = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(pnBigEndian, packetNumber);
            for (int i = 0; i < 8; i++)
            {
                nonce[4 + i] ^= pnBigEndian[i];
            }

            int ciphertextLen = packet.Length - headerLen - 16;
            if (ciphertextLen <= 0)
            {
                return false;
            }

            ReadOnlySpan<byte> ciphertext = packet.Slice(headerLen, ciphertextLen);
            ReadOnlySpan<byte> tag = packet.Slice(headerLen + ciphertextLen, 16);

            plaintextBuffer = ArrayPool<byte>.Shared.Rent(ciphertextLen);
            using var aesGcm = new AesGcm(key, 16);
            try
            {
                aesGcm.Decrypt(nonce, ciphertext, tag, plaintextBuffer.AsSpan(0, ciphertextLen), aad.AsSpan(0, headerLen));
                plaintextLen = ciphertextLen;
                return true;
            }
            catch (CryptographicException)
            {
                ArrayPool<byte>.Shared.Return(plaintextBuffer);
                plaintextBuffer = null;
                return false;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(aad);
        }
    }

    internal static void DeriveInitialKeys(
        uint version,
        ReadOnlySpan<byte> dcid,
        out byte[] initialSecret,
        out byte[] clientInitialSecret,
        out byte[] key,
        out byte[] iv,
        out byte[] hp)
    {
        if (!TryGetVersionParams(version, out ReadOnlySpan<byte> salt, out string keyLabel, out string ivLabel, out string hpLabel))
        {
            throw new ArgumentException($"unsupported quic version: 0x{version:x8}", nameof(version));
        }

        initialSecret = new byte[32];
        HKDF.Extract(HashAlgorithmName.SHA256, dcid, salt, initialSecret);

        clientInitialSecret = HkdfExpandLabel(initialSecret, "client in", 32);
        key = HkdfExpandLabel(clientInitialSecret, keyLabel, 16);
        iv = HkdfExpandLabel(clientInitialSecret, ivLabel, 12);
        hp = HkdfExpandLabel(clientInitialSecret, hpLabel, 16);
    }

    internal static byte[] HkdfExpandLabel(ReadOnlySpan<byte> secret, string label, int length)
    {
        // RFC 8446 Section 7.1:
        // struct {
        //   uint16 length = Length;
        //   opaque label<7..255> = "tls13 " + Label;
        //   opaque context<0..255> = Context;
        // } HkdfLabel;
        const string prefix = "tls13 ";
        int fullLabelLen = prefix.Length + label.Length;
        Span<byte> info = stackalloc byte[2 + 1 + fullLabelLen + 1];

        BinaryPrimitives.WriteUInt16BigEndian(info[..2], (ushort)length);
        info[2] = (byte)fullLabelLen;
        Encoding.ASCII.GetBytes(prefix, info.Slice(3, prefix.Length));
        Encoding.ASCII.GetBytes(label, info.Slice(3 + prefix.Length, label.Length));
        info[3 + fullLabelLen] = 0; // empty context

        byte[] output = new byte[length];
        HKDF.Expand(HashAlgorithmName.SHA256, secret, output, info);
        return output;
    }

    private static bool TryGetVersionParams(
        uint version,
        out ReadOnlySpan<byte> salt,
        out string keyLabel,
        out string ivLabel,
        out string hpLabel)
    {
        switch (version)
        {
            case Version1:
                salt = SaltV1;
                keyLabel = "quic key";
                ivLabel = "quic iv";
                hpLabel = "quic hp";
                return true;
            case Version2:
                salt = SaltV2;
                keyLabel = "quicv2 key";
                ivLabel = "quicv2 iv";
                hpLabel = "quicv2 hp";
                return true;
            case VersionDraft29:
                salt = SaltDraft29;
                keyLabel = "quic key";
                ivLabel = "quic iv";
                hpLabel = "quic hp";
                return true;
            default:
                salt = default;
                keyLabel = string.Empty;
                ivLabel = string.Empty;
                hpLabel = string.Empty;
                return false;
        }
    }

    private static bool IsInitialPacketType(byte firstByte, uint version)
    {
        int packetType = (firstByte & 0x30) >> 4;
        return version switch
        {
            Version1 or VersionDraft29 => packetType == 0x00,
            Version2 => packetType == 0x01,
            _ => false
        };
    }

    private static void ParseCryptoFrames(ReadOnlySpan<byte> payload, List<QuicCryptoFragment> output)
    {
        int pos = 0;
        while (pos < payload.Length)
        {
            byte frameType = payload[pos++];
            if (frameType == 0x00) // PADDING
            {
                while (pos < payload.Length && payload[pos] == 0x00)
                {
                    pos++;
                }
                continue;
            }

            if (frameType == 0x01) // PING
            {
                continue;
            }

            if (frameType == 0x02 || frameType == 0x03) // ACK
            {
                if (!TryReadVarInt(payload, ref pos, out _) // Largest Acknowledged
                    || !TryReadVarInt(payload, ref pos, out _) // ACK Delay
                    || !TryReadVarInt(payload, ref pos, out ulong rangeCount)
                    || !TryReadVarInt(payload, ref pos, out _) // First ACK Range
                    || rangeCount > (ulong)payload.Length)
                {
                    return;
                }

                for (ulong i = 0; i < rangeCount; i++)
                {
                    if (!TryReadVarInt(payload, ref pos, out _) || !TryReadVarInt(payload, ref pos, out _))
                    {
                        return;
                    }
                }

                if (frameType == 0x03)
                {
                    if (!TryReadVarInt(payload, ref pos, out _)
                        || !TryReadVarInt(payload, ref pos, out _)
                        || !TryReadVarInt(payload, ref pos, out _))
                    {
                        return;
                    }
                }

                continue;
            }

            if (frameType == 0x06) // CRYPTO
            {
                if (!TryReadVarInt(payload, ref pos, out ulong cryptoOffset)
                    || !TryReadVarInt(payload, ref pos, out ulong cryptoLen))
                {
                    return;
                }

                if (cryptoLen > (ulong)(payload.Length - pos))
                {
                    return;
                }

                if (cryptoOffset < MaxCryptoAssembleBytes && cryptoLen > 0)
                {
                    int copyLen = (int)Math.Min(cryptoLen, (ulong)(MaxCryptoAssembleBytes - (int)cryptoOffset));
                    output.Add(new QuicCryptoFragment((int)cryptoOffset, payload.Slice(pos, copyLen).ToArray()));
                }

                pos += (int)cryptoLen;
                continue;
            }

            // 遇到 CONNECTION_CLOSE (0x1c/0x1d) 或其他未预期帧，安全停止解析
            return;
        }
    }

    internal static bool TryReadVarInt(ReadOnlySpan<byte> data, ref int pos, out ulong value)
    {
        value = 0;
        if (pos >= data.Length)
        {
            return false;
        }

        byte first = data[pos];
        int prefix = first >> 6;
        int len = 1 << prefix;
        if (pos + len > data.Length)
        {
            return false;
        }

        ulong v = (ulong)(first & 0x3F);
        for (int i = 1; i < len; i++)
        {
            v = (v << 8) | data[pos + i];
        }

        pos += len;
        value = v;
        return true;
    }
}

/// <summary>
/// QUIC Initial CRYPTO 流重组器（用于多 Initial 包分片的 ClientHello 嗅探）。
/// </summary>
public sealed class QuicCryptoAssembler
{
    private const int MaxBufferBytes = 16384;
    private const int MaxFragments = 64;
    private readonly byte[] _buffer = new byte[MaxBufferBytes];
    private readonly List<(int Start, int End)> _ranges = [];
    private int _contiguousEnd;

    public void Add(QuicCryptoFragment fragment)
    {
        if (_ranges.Count >= MaxFragments
            || fragment.Offset < 0
            || fragment.Offset >= MaxBufferBytes
            || fragment.Data.Length == 0)
        {
            return;
        }

        int len = Math.Min(fragment.Data.Length, MaxBufferBytes - fragment.Offset);
        fragment.Data.AsSpan(0, len).CopyTo(_buffer.AsSpan(fragment.Offset));
        int end = fragment.Offset + len;
        _ranges.Add((fragment.Offset, end));
        RecomputeContiguousEnd();
    }

    public SniffResult TrySniff()
    {
        if (_contiguousEnd < 4)
        {
            return _ranges.Count > 0 ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }

        return TlsSniffer.TryParseClientHelloSni(_buffer.AsSpan(0, _contiguousEnd), allowPartial: true);
    }

    private void RecomputeContiguousEnd()
    {
        _ranges.Sort(static (a, b) => a.Start.CompareTo(b.Start));
        int end = 0;
        foreach ((int s, int e) in _ranges)
        {
            if (s <= end)
            {
                if (e > end)
                {
                    end = e;
                }
            }
            else
            {
                break;
            }
        }
        _contiguousEnd = end;
    }
}
