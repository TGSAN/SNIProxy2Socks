using System.Buffers;
using System.Buffers.Binary;
using System.Text;

namespace SNIProxy2Socks.Sniffer;

/// <summary>
/// TLS ClientHello SNI 嗅探器（参考 mihomo TLS Sniffer，支持多 Record 分片）。
/// </summary>
public static class TlsSniffer
{
    private const int MaxHandshakeBytes = 16384;

    public static SniffResult Sniff(ReadOnlySpan<byte> data)
    {
        if (data.Length < 5)
        {
            return data.Length == 0 || (data[0] == 0x16 && (data.Length < 2 || data[1] == 0x03))
                ? SniffResult.NeedMore()
                : SniffResult.NotMatch();
        }

        // TLS Handshake Record: type=0x16, legacy_version=0x0300..0x0304
        if (data[0] != 0x16 || data[1] != 0x03 || data[2] > 0x04)
        {
            return SniffResult.NotMatch();
        }

        int firstRecordLength = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(3, 2));
        if (firstRecordLength < 4 || firstRecordLength > 18432)
        {
            return SniffResult.NotMatch();
        }

        if (data.Length < 9)
        {
            return SniffResult.NeedMore();
        }

        // Handshake Type 必须是 ClientHello (0x01)
        if (data[5] != 0x01)
        {
            return SniffResult.NotMatch();
        }

        int handshakeLength = (data[6] << 16) | (data[7] << 8) | data[8];
        if (handshakeLength < 38 || handshakeLength > MaxHandshakeBytes)
        {
            return SniffResult.NotMatch();
        }

        int totalHandshakeNeeded = 4 + handshakeLength;

        // 单 Record 包含完整 ClientHello（最常见情形）
        if (firstRecordLength >= totalHandshakeNeeded)
        {
            int available = Math.Min(data.Length - 5, totalHandshakeNeeded);
            SniffResult res = TryParseClientHelloSni(data.Slice(5, available), allowPartial: true);
            if (res.Status != SniffStatus.NeedMoreData)
            {
                return res;
            }

            return available < totalHandshakeNeeded ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }

        // 多 Record 分片重组：拼接连续的 0x16 Record 负载
        byte[] rented = ArrayPool<byte>.Shared.Rent(totalHandshakeNeeded);
        try
        {
            int assembled = 0;
            int offset = 0;
            bool needMore = false;

            while (offset < data.Length && assembled < totalHandshakeNeeded)
            {
                if (data.Length - offset < 5)
                {
                    needMore = true;
                    break;
                }

                if (data[offset] != 0x16 || data[offset + 1] != 0x03 || data[offset + 2] > 0x04)
                {
                    return SniffResult.NotMatch();
                }

                int recLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset + 3, 2));
                if (recLen == 0 || recLen > 18432)
                {
                    return SniffResult.NotMatch();
                }

                int payloadOffset = offset + 5;
                int availableInRec = Math.Min(recLen, data.Length - payloadOffset);
                int toCopy = Math.Min(availableInRec, totalHandshakeNeeded - assembled);
                data.Slice(payloadOffset, toCopy).CopyTo(rented.AsSpan(assembled));
                assembled += toCopy;

                if (data.Length - payloadOffset < recLen)
                {
                    needMore = true;
                    break;
                }

                offset = payloadOffset + recLen;
            }

            SniffResult parsed = TryParseClientHelloSni(rented.AsSpan(0, assembled), allowPartial: true);
            if (parsed.Status == SniffStatus.Matched || parsed.Status == SniffStatus.NotMatched)
            {
                return parsed;
            }

            return (needMore || assembled < totalHandshakeNeeded)
                ? SniffResult.NeedMore()
                : SniffResult.NotMatch();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    /// <summary>
    /// 从 TLS Handshake 负载（以 HandshakeType 0x01 开头）提取 SNI 主机名。
    /// 供 TLS 与 QUIC 嗅探器共同复用。
    /// </summary>
    public static SniffResult TryParseClientHelloSni(ReadOnlySpan<byte> handshake, bool allowPartial = false)
    {
        if (handshake.Length < 4)
        {
            return allowPartial ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }

        if (handshake[0] != 0x01)
        {
            return SniffResult.NotMatch();
        }

        int bodyLen = (handshake[1] << 16) | (handshake[2] << 8) | handshake[3];
        if (bodyLen < 38 || bodyLen > MaxHandshakeBytes)
        {
            return SniffResult.NotMatch();
        }

        int totalLen = 4 + bodyLen;
        if (!allowPartial && handshake.Length < totalLen)
        {
            return SniffResult.NotMatch();
        }

        ReadOnlySpan<byte> buf = handshake.Length > totalLen ? handshake[..totalLen] : handshake;
        int pos = 4;

        // legacy_version (2) + random (32)
        if (buf.Length < pos + 34)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }

        // 校验 TLS legacy_version
        if (buf[pos] != 0x03 || buf[pos + 1] > 0x04)
        {
            return SniffResult.NotMatch();
        }
        pos += 34;

        // legacy_session_id (1 + len)
        if (buf.Length < pos + 1)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }
        int sessionIdLen = buf[pos++];
        if (sessionIdLen > 32)
        {
            return SniffResult.NotMatch();
        }
        if (buf.Length < pos + sessionIdLen)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }
        pos += sessionIdLen;

        // cipher_suites (2 + len)
        if (buf.Length < pos + 2)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }
        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(pos, 2));
        pos += 2;
        if (cipherSuitesLen < 2 || (cipherSuitesLen & 1) != 0)
        {
            return SniffResult.NotMatch();
        }
        if (buf.Length < pos + cipherSuitesLen)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }
        pos += cipherSuitesLen;

        // legacy_compression_methods (1 + len)
        if (buf.Length < pos + 1)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }
        int compLen = buf[pos++];
        if (compLen < 1)
        {
            return SniffResult.NotMatch();
        }
        if (buf.Length < pos + compLen)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }
        pos += compLen;

        // extensions_length (2)
        if (buf.Length < pos + 2)
        {
            return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }
        int extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(pos, 2));
        pos += 2;

        int extBlockEnd = pos + extensionsLen;
        if (extBlockEnd > totalLen)
        {
            return SniffResult.NotMatch();
        }

        int extensionsEnd = Math.Min(buf.Length, extBlockEnd);
        while (pos + 4 <= extensionsEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(buf.Slice(pos + 2, 2));
            pos += 4;

            if (pos + extLen > extBlockEnd)
            {
                return SniffResult.NotMatch();
            }

            if (pos + extLen > extensionsEnd)
            {
                return allowPartial && buf.Length < totalLen ? SniffResult.NeedMore() : SniffResult.NotMatch();
            }

            if (extType == 0x0000) // server_name
            {
                return ParseServerNameExtension(buf.Slice(pos, extLen));
            }

            pos += extLen;
        }

        if (buf.Length < totalLen)
        {
            return allowPartial ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }

        return SniffResult.NotMatch();
    }

    private static SniffResult ParseServerNameExtension(ReadOnlySpan<byte> extData)
    {
        if (extData.Length < 2)
        {
            return SniffResult.NotMatch();
        }

        int listLen = BinaryPrimitives.ReadUInt16BigEndian(extData[..2]);
        if (listLen + 2 > extData.Length)
        {
            return SniffResult.NotMatch();
        }

        int pos = 2;
        int end = 2 + listLen;
        while (pos + 3 <= end)
        {
            byte nameType = extData[pos];
            int nameLen = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(pos + 1, 2));
            pos += 3;

            if (pos + nameLen > end)
            {
                return SniffResult.NotMatch();
            }

            if (nameType == 0x00) // host_name
            {
                string rawHost = Encoding.ASCII.GetString(extData.Slice(pos, nameLen));
                return DomainValidator.TryNormalizeDomain(rawHost, out string domain)
                    ? SniffResult.Match(domain)
                    : SniffResult.NotMatch();
            }

            pos += nameLen;
        }

        return SniffResult.NotMatch();
    }
}
