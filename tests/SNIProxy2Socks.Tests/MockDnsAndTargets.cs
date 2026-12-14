using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using SNIProxy2Socks.Dns;
using SNIProxy2Socks.Sniffer;

namespace SNIProxy2Socks.Tests;

internal sealed class FakeTimeProvider(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public override long GetTimestamp() => _now.UtcTicks;

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    public void Advance(TimeSpan delta) => _now += delta;
}

internal static class TestAssert
{
    public static void True(bool condition, string message)
    {
        if (!condition)
        {
            throw new Exception($"断言失败: {message}");
        }
    }

    public static void Equal<T>(T expected, T actual, string message)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
        {
            throw new Exception($"断言失败 ({message}): 期望={expected}, 实际={actual}");
        }
    }

    public static void BytesEqual(ReadOnlySpan<byte> expected, ReadOnlySpan<byte> actual, string message)
    {
        if (!expected.SequenceEqual(actual))
        {
            throw new Exception(
                $"字节断言失败 ({message}):\n  期望: {Convert.ToHexString(expected)}\n  实际: {Convert.ToHexString(actual)}");
        }
    }
}

/// <summary>
/// 本地模拟 DNS 服务器，支持 UDP、TCP、DoT (tls://) 与 DoH (https://)。
/// </summary>
internal sealed class MockDnsSuite : IAsyncDisposable
{
    private readonly Func<string, DnsRecordType, (IPAddress? Ip, uint Ttl)> _resolver;
    private readonly X509Certificate2 _cert;
    private readonly CancellationTokenSource _cts = new();

    private readonly UdpClient _udpServer;
    private readonly TcpListener _tcpListener;
    private readonly TcpListener _dotListener;
    private readonly TcpListener _dohListener;

    public int UdpPort { get; }
    public int TcpPort { get; }
    public int DotPort { get; }
    public int DohPort { get; }
    public X509Certificate2 Certificate => _cert;

    public MockDnsSuite(Func<string, DnsRecordType, (IPAddress? Ip, uint Ttl)> resolver)
    {
        _resolver = resolver;
        _cert = CreateSelfSignedCert();

        _udpServer = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        UdpPort = ((IPEndPoint)_udpServer.Client.LocalEndPoint!).Port;

        _tcpListener = new TcpListener(IPAddress.Loopback, 0);
        _tcpListener.Start();
        TcpPort = ((IPEndPoint)_tcpListener.LocalEndpoint).Port;

        _dotListener = new TcpListener(IPAddress.Loopback, 0);
        _dotListener.Start();
        DotPort = ((IPEndPoint)_dotListener.LocalEndpoint).Port;

        _dohListener = new TcpListener(IPAddress.Loopback, 0);
        _dohListener.Start();
        DohPort = ((IPEndPoint)_dohListener.LocalEndpoint).Port;

        _ = Task.Run(() => RunUdpLoopAsync(_cts.Token));
        _ = Task.Run(() => RunTcpLoopAsync(_tcpListener, useTls: false, _cts.Token));
        _ = Task.Run(() => RunTcpLoopAsync(_dotListener, useTls: true, _cts.Token));
        _ = Task.Run(() => RunDohLoopAsync(_cts.Token));
    }

    private async Task RunUdpLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult recv = await _udpServer.ReceiveAsync(ct).ConfigureAwait(false);
                byte[] response = BuildDnsResponse(recv.Buffer);
                await _udpServer.SendAsync(response, recv.RemoteEndPoint, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private async Task RunTcpLoopAsync(TcpListener listener, bool useTls, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                TcpClient client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        Stream stream = client.GetStream();
                        SslStream? ssl = null;
                        if (useTls)
                        {
                            ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                            await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                            {
                                ServerCertificate = _cert,
                                ClientCertificateRequired = false,
                                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                            }, ct).ConfigureAwait(false);
                            stream = ssl;
                        }

                        try
                        {
                            byte[] lenBuf = new byte[2];
                            while (!ct.IsCancellationRequested)
                            {
                                int read;
                                try
                                {
                                    await stream.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);
                                    read = 2;
                                }
                                catch (EndOfStreamException)
                                {
                                    break;
                                }
                                if (read == 0) break;

                                int qLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                                byte[] query = new byte[qLen];
                                await stream.ReadExactlyAsync(query, ct).ConfigureAwait(false);

                                byte[] resp = BuildDnsResponse(query);
                                byte[] framed = new byte[2 + resp.Length];
                                BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)resp.Length);
                                resp.CopyTo(framed, 2);
                                await stream.WriteAsync(framed, ct).ConfigureAwait(false);
                                await stream.FlushAsync(ct).ConfigureAwait(false);
                            }
                        }
                        finally
                        {
                            if (ssl is not null) await ssl.DisposeAsync().ConfigureAwait(false);
                        }
                    }
                }, ct);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private async Task RunDohLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                TcpClient client = await _dohListener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(async () =>
                {
                    using (client)
                    await using (var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false))
                    {
                        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                        {
                            ServerCertificate = _cert,
                            ClientCertificateRequired = false,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            ApplicationProtocols = [SslApplicationProtocol.Http11]
                        }, ct).ConfigureAwait(false);

                        // 简易 HTTP/1.1 解析（支持 keep-alive）
                        while (!ct.IsCancellationRequested)
                        {
                            byte[] headerBuf = new byte[8192];
                            int total = 0;
                            int headerEnd = -1;

                            while (total < headerBuf.Length)
                            {
                                int n = await ssl.ReadAsync(headerBuf.AsMemory(total, headerBuf.Length - total), ct)
                                    .ConfigureAwait(false);
                                if (n == 0) return;
                                total += n;
                                headerEnd = FindHeaderEnd(headerBuf.AsSpan(0, total));
                                if (headerEnd >= 0) break;
                            }

                            if (headerEnd < 0) return;

                            string headerText = Encoding.ASCII.GetString(headerBuf, 0, headerEnd);
                            int contentLength = ParseContentLength(headerText);
                            int bodyOffset = headerEnd + 4;
                            int alreadyHave = total - bodyOffset;

                            byte[] body = new byte[contentLength];
                            if (alreadyHave > 0)
                            {
                                int copy = Math.Min(alreadyHave, contentLength);
                                Array.Copy(headerBuf, bodyOffset, body, 0, copy);
                                if (copy < contentLength)
                                {
                                    await ssl.ReadExactlyAsync(body.AsMemory(copy, contentLength - copy), ct)
                                        .ConfigureAwait(false);
                                }
                            }
                            else if (contentLength > 0)
                            {
                                await ssl.ReadExactlyAsync(body, ct).ConfigureAwait(false);
                            }

                            byte[] dnsResp = BuildDnsResponse(body);
                            string respHeader =
                                $"HTTP/1.1 200 OK\r\n" +
                                $"Content-Type: application/dns-message\r\n" +
                                $"Content-Length: {dnsResp.Length}\r\n" +
                                $"Connection: keep-alive\r\n\r\n";
                            byte[] respHeaderBytes = Encoding.ASCII.GetBytes(respHeader);
                            await ssl.WriteAsync(respHeaderBytes, ct).ConfigureAwait(false);
                            await ssl.WriteAsync(dnsResp, ct).ConfigureAwait(false);
                            await ssl.FlushAsync(ct).ConfigureAwait(false);
                        }
                    }
                }, ct);
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private static int FindHeaderEnd(ReadOnlySpan<byte> buf)
    {
        for (int i = 0; i <= buf.Length - 4; i++)
        {
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n')
            {
                return i;
            }
        }
        return -1;
    }

    private static int ParseContentLength(string headers)
    {
        foreach (string line in headers.Split("\r\n"))
        {
            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
            {
                if (int.TryParse(line.AsSpan(15).Trim(), out int len))
                {
                    return len;
                }
            }
        }
        return 0;
    }

    private byte[] BuildDnsResponse(ReadOnlySpan<byte> query)
    {
        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(query[..2]);
        int pos = 12;
        string domain = ReadDomainName(query, ref pos);
        ushort qtypeVal = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(pos, 2));
        DnsRecordType qtype = (DnsRecordType)qtypeVal;
        int questionEnd = pos + 4;

        (IPAddress? ip, uint ttl) = _resolver(domain, qtype);
        bool hasAnswer = ip is not null &&
            ((qtype == DnsRecordType.A && ip.AddressFamily == AddressFamily.InterNetwork) ||
             (qtype == DnsRecordType.AAAA && ip.AddressFamily == AddressFamily.InterNetworkV6));

        int questionLen = questionEnd - 12;
        byte[] answerBytes = Array.Empty<byte>();
        if (hasAnswer)
        {
            byte[] ipBytes = ip!.GetAddressBytes();
            answerBytes = new byte[12 + ipBytes.Length];
            BinaryPrimitives.WriteUInt16BigEndian(answerBytes.AsSpan(0, 2), 0xC00C); // Pointer to offset 12
            BinaryPrimitives.WriteUInt16BigEndian(answerBytes.AsSpan(2, 2), qtypeVal);
            BinaryPrimitives.WriteUInt16BigEndian(answerBytes.AsSpan(4, 2), 1); // IN
            BinaryPrimitives.WriteUInt32BigEndian(answerBytes.AsSpan(6, 4), ttl);
            BinaryPrimitives.WriteUInt16BigEndian(answerBytes.AsSpan(10, 2), (ushort)ipBytes.Length);
            ipBytes.CopyTo(answerBytes, 12);
        }

        byte[] resp = new byte[12 + questionLen + answerBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), txId);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), 0x8180); // QR=1, RD=1, RA=1, NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), (ushort)(hasAnswer ? 1 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(10, 2), 0);
        query.Slice(12, questionLen).CopyTo(resp.AsSpan(12));
        if (hasAnswer)
        {
            answerBytes.CopyTo(resp.AsSpan(12 + questionLen));
        }

        return resp;
    }

    private static string ReadDomainName(ReadOnlySpan<byte> msg, ref int pos)
    {
        var sb = new StringBuilder();
        while (pos < msg.Length)
        {
            byte len = msg[pos++];
            if (len == 0) break;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(msg.Slice(pos, len)));
            pos += len;
        }
        return sb.ToString().ToLowerInvariant();
    }

    private static X509Certificate2 CreateSelfSignedCert()
    {
        using RSA rsa = RSA.Create(2048);
        var req = new CertificateRequest(
            "CN=localhost",
            rsa,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        san.AddDnsName("node-a.dns.example.com");
        san.AddDnsName("node-b.dns.example.com");
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        using X509Certificate2 ephemeral = req.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1),
            DateTimeOffset.UtcNow.AddDays(30));
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);
    }

    public ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _udpServer.Dispose();
        _tcpListener.Stop();
        _dotListener.Stop();
        _dohListener.Stop();
        _cert.Dispose();
        _cts.Dispose();
        return ValueTask.CompletedTask;
    }
}

/// <summary>
/// 测试报文构造工具（TLS ClientHello / QUIC Initial 包）。
/// </summary>
internal static class TestPacketBuilder
{
    public static byte[] BuildTlsClientHelloHandshake(string? sni, int paddingExtensionLength = 0)
    {
        using var ms = new MemoryStream();
        // Handshake placeholder: type(1) + len(3)
        ms.WriteByte(0x01);
        ms.Write([0, 0, 0]);

        // legacy_version TLS 1.2 + random(32)
        ms.Write([0x03, 0x03]);
        ms.Write(new byte[32]);

        // session_id (0)
        ms.WriteByte(0x00);

        // cipher_suites (TLS_AES_128_GCM_SHA256)
        ms.Write([0x00, 0x02, 0x13, 0x01]);

        // compression_methods (null)
        ms.Write([0x01, 0x00]);

        using var extStream = new MemoryStream();
        if (paddingExtensionLength > 0)
        {
            extStream.Write([0x00, 0x15]); // padding extension (21)
            byte[] lenBuf = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(lenBuf, (ushort)paddingExtensionLength);
            extStream.Write(lenBuf);
            extStream.Write(new byte[paddingExtensionLength]);
        }

        if (sni is not null)
        {
            byte[] hostBytes = Encoding.ASCII.GetBytes(sni);
            int serverNameListLen = 1 + 2 + hostBytes.Length;
            int extDataLen = 2 + serverNameListLen;

            byte[] header = new byte[9];
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(0, 2), 0x0000); // SNI
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2, 2), (ushort)extDataLen);
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4, 2), (ushort)serverNameListLen);
            header[6] = 0x00; // host_name
            BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(7, 2), (ushort)hostBytes.Length);
            extStream.Write(header);
            extStream.Write(hostBytes);
        }

        byte[] extBytes = extStream.ToArray();
        byte[] extTotalLen = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(extTotalLen, (ushort)extBytes.Length);
        ms.Write(extTotalLen);
        ms.Write(extBytes);

        byte[] result = ms.ToArray();
        int bodyLen = result.Length - 4;
        result[1] = (byte)(bodyLen >> 16);
        result[2] = (byte)(bodyLen >> 8);
        result[3] = (byte)bodyLen;
        return result;
    }

    public static byte[] WrapTlsRecord(ReadOnlySpan<byte> handshakeFragment)
    {
        byte[] rec = new byte[5 + handshakeFragment.Length];
        rec[0] = 0x16;
        rec[1] = 0x03;
        rec[2] = 0x01;
        BinaryPrimitives.WriteUInt16BigEndian(rec.AsSpan(3, 2), (ushort)handshakeFragment.Length);
        handshakeFragment.CopyTo(rec.AsSpan(5));
        return rec;
    }

    public static byte[] BuildEncryptedQuicInitialPacket(
        uint version,
        ReadOnlySpan<byte> dcid,
        ulong packetNumber,
        int cryptoOffset,
        ReadOnlySpan<byte> cryptoData,
        int minTotalSize = 1200)
    {
        QuicSniffer.DeriveInitialKeys(version, dcid, out _, out _, out byte[] key, out byte[] iv, out byte[] hp);

        // 构造 CRYPTO 帧 + PADDING
        var frameBuf = new List<byte> { 0x06 }; // CRYPTO
        WriteVarInt(frameBuf, (ulong)cryptoOffset);
        WriteVarInt(frameBuf, (ulong)cryptoData.Length);
        frameBuf.AddRange(cryptoData.ToArray());

        int pnLen = 2;
        byte firstByteBase = version == QuicSniffer.Version2 ? (byte)0xD0 : (byte)0xC0;
        byte unprotectedFirstByte = (byte)(firstByteBase | (pnLen - 1));

        // 先估算 header 长度，补足 PADDING 到 minTotalSize
        var headerPrefix = new List<byte> { unprotectedFirstByte };
        byte[] verBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(verBytes, version);
        headerPrefix.AddRange(verBytes);
        headerPrefix.Add((byte)dcid.Length);
        headerPrefix.AddRange(dcid.ToArray());
        headerPrefix.Add(0x00); // scid len 0
        headerPrefix.Add(0x00); // token len 0

        // 先用 2 字节 varint 表示 Length（最大支持 16383）
        int approxHeaderLen = headerPrefix.Count + 2 + pnLen;
        while (approxHeaderLen + frameBuf.Count + 16 < minTotalSize)
        {
            frameBuf.Add(0x00); // PADDING
        }

        byte[] plaintext = frameBuf.ToArray();
        int packetLength = pnLen + plaintext.Length + 16;

        // 写 2 字节 QUIC varint (0x4000 | len)
        headerPrefix.Add((byte)(0x40 | (packetLength >> 8)));
        headerPrefix.Add((byte)(packetLength & 0xFF));

        int pnOffset = headerPrefix.Count;
        byte[] aad = new byte[pnOffset + pnLen];
        headerPrefix.CopyTo(aad);
        aad[pnOffset] = (byte)(packetNumber >> 8);
        aad[pnOffset + 1] = (byte)packetNumber;

        Span<byte> nonce = stackalloc byte[12];
        iv.CopyTo(nonce);
        Span<byte> pnBigEndian = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(pnBigEndian, packetNumber);
        for (int i = 0; i < 8; i++) nonce[4 + i] ^= pnBigEndian[i];

        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[16];
        using (var aesGcm = new AesGcm(key, 16))
        {
            aesGcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        }

        byte[] packet = new byte[aad.Length + ciphertext.Length + tag.Length];
        aad.CopyTo(packet, 0);
        ciphertext.CopyTo(packet, aad.Length);
        tag.CopyTo(packet, aad.Length + ciphertext.Length);

        // 应用 Header Protection
        ReadOnlySpan<byte> sample = packet.AsSpan(pnOffset + 4, 16);
        Span<byte> mask = stackalloc byte[16];
        using (Aes aes = Aes.Create())
        {
            aes.Key = hp;
            aes.EncryptEcb(sample, mask, PaddingMode.None);
        }

        packet[0] ^= (byte)(mask[0] & 0x0F);
        for (int i = 0; i < pnLen; i++)
        {
            packet[pnOffset + i] ^= mask[1 + i];
        }

        return packet;
    }

    private static void WriteVarInt(List<byte> list, ulong val)
    {
        if (val <= 63)
        {
            list.Add((byte)val);
        }
        else if (val <= 16383)
        {
            list.Add((byte)(0x40 | (val >> 8)));
            list.Add((byte)(val & 0xFF));
        }
        else
        {
            list.Add((byte)(0x80 | (val >> 24)));
            list.Add((byte)((val >> 16) & 0xFF));
            list.Add((byte)((val >> 8) & 0xFF));
            list.Add((byte)(val & 0xFF));
        }
    }
}
