using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Sniffer;
using SNIProxy2Socks.Socks5;

namespace SNIProxy2Socks.Tests;

internal static class IntegrationTests
{
    private static readonly IPAddress OrigIp = IPAddress.Parse("127.0.0.10");
    private static readonly IPAddress HkIp = IPAddress.Parse("127.0.0.20");
    private static readonly IPAddress MyIp = IPAddress.Parse("127.0.0.30");
    private static readonly IPAddress DirectIp = IPAddress.Parse("127.0.0.40");

    public static async Task RunAllAsync()
    {
        await TestFullSocks5RoutingAndAuthAsync();
        await TestDisabledSniffersFallbackAsync();
        await TestDnsHijackEnabledAndDisabledAsync();
        await TestMultiDnsFailoverAsync();
        await TestRobustnessAndTimeoutsAsync();
        await TestUdpSpoofFilterAndServerShutdownAsync();
    }

    private static async Task TestFullSocks5RoutingAndAuthAsync()
    {
        await using var directDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (DirectIp, 60u) : (null, 0u));
        await using var hkDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (HkIp, 60u) : (null, 0u));
        await using var myDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (MyIp, 60u) : (null, 0u));

        await using var backends = new BackendEchoCluster();
        int targetPort = backends.Port;

        var rawConfig = new AppConfig
        {
            Address = "127.0.0.1",
            Port = 0,
            Settings = new SnifferSettings
            {
                CacheSize = 1000,
                SnifferHttp = true,
                SnifferTls = true,
                SnifferQuic = true,
                SnifferTimeoutMs = 400,
                DnsTimeoutMs = 3000
            },
            Rule = new Dictionary<string, UserRuleConfig>
            {
                ["Direct"] = new()
                {
                    Password = "P@ssw0rd0",
                    Dns = [$"udp://127.0.0.1:{directDns.UdpPort}", $"tcp://127.0.0.1:{directDns.TcpPort}"]
                },
                ["HK"] = new()
                {
                    Password = "P@ssw0rd1",
                    Dns = [$"tls://127.0.0.1:{hkDns.DotPort}", $"https://127.0.0.1:{hkDns.DohPort}/profile-a"]
                },
                ["MY"] = new()
                {
                    Password = "P@ssw0rd2",
                    Dns = [$"tls://127.0.0.1:{myDns.DotPort}", $"https://127.0.0.1:{myDns.DohPort}/profile-b"]
                }
            }
        };

        ValidatedConfig cfg = ConfigLoader.Validate(rawConfig, allowEphemeralPort: true);
        await using var server = new Socks5Server(
            cfg,
            log: _ => { },
            testDnsCertCallback: (_, _, _, _) => true);
        server.Start();
        int proxyPort = server.ListenPort;

        // 1. 鉴权失败测试（无认证、错密码、不存在用户）
        await AssertAuthRejectedAsync(proxyPort);

        // 2. 多用户单端口复用 + Redir-Host
        string hkRedirResp = await Socks5TcpExchangeAsync(
            proxyPort, "HK", "P@ssw0rd1",
            domain: "geo.example.com", ip: null, targetPort,
            Encoding.ASCII.GetBytes("hello-hk"));
        TestAssert.True(hkRedirResp.StartsWith("TCP:HK|"), $"HK Redir-Host 应到达 HK 后端，实际={hkRedirResp}");

        string myRedirResp = await Socks5TcpExchangeAsync(
            proxyPort, "MY", "P@ssw0rd2",
            domain: "geo.example.com", ip: null, targetPort,
            Encoding.ASCII.GetBytes("hello-my"));
        TestAssert.True(myRedirResp.StartsWith("TCP:MY|"), $"MY Redir-Host 应到达 MY 后端，实际={myRedirResp}");

        string directRedirResp = await Socks5TcpExchangeAsync(
            proxyPort, "Direct", "P@ssw0rd0",
            domain: "geo.example.com", ip: null, targetPort,
            Encoding.ASCII.GetBytes("hello-direct"));
        TestAssert.True(directRedirResp.StartsWith("TCP:DIRECT|"), $"Direct Redir-Host 应到达 Direct 后端，实际={directRedirResp}");

        // 3. TCP 无 Redir-Host + HTTP Sniffer
        byte[] httpPayload = Encoding.ASCII.GetBytes("GET /ip HTTP/1.1\r\nHost: http.sniff.test\r\n\r\n");
        string httpSniffResp = await Socks5TcpExchangeAsync(
            proxyPort, "HK", "P@ssw0rd1",
            domain: null, ip: OrigIp, targetPort,
            httpPayload);
        TestAssert.True(httpSniffResp.StartsWith("TCP:HK|"), $"HTTP Sniff 应路由到 HK 后端，实际={httpSniffResp}");

        // 4. TCP 无 Redir-Host + TLS Sniffer
        byte[] tlsPayload = TestPacketBuilder.WrapTlsRecord(
            TestPacketBuilder.BuildTlsClientHelloHandshake("tls.sniff.test"));
        string tlsSniffResp = await Socks5TcpExchangeAsync(
            proxyPort, "MY", "P@ssw0rd2",
            domain: null, ip: OrigIp, targetPort,
            tlsPayload);
        TestAssert.True(tlsSniffResp.StartsWith("TCP:MY|"), $"TLS Sniff 应路由到 MY 后端，实际={tlsSniffResp}");

        // 5. TCP 未知二进制协议回退原始 IP
        string binaryResp = await Socks5TcpExchangeAsync(
            proxyPort, "HK", "P@ssw0rd1",
            domain: null, ip: OrigIp, targetPort,
            [0x99, 0x88, 0x77, 0x66, 0x55]);
        TestAssert.True(binaryResp.StartsWith("TCP:ORIG|"), $"未知二进制应直连原始 IP，实际={binaryResp}");

        // 6. 未鉴权 UDP 包直接丢弃
        using (var unauthUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
        {
            byte[] pkt = BuildSocks5UdpPacket(null, OrigIp, (ushort)targetPort, "unauth"u8.ToArray());
            await unauthUdp.SendAsync(pkt, new IPEndPoint(IPAddress.Loopback, proxyPort));
            using var waitCts = new CancellationTokenSource(250);
            bool gotReply = false;
            try
            {
                await unauthUdp.ReceiveAsync(waitCts.Token);
                gotReply = true;
            }
            catch (OperationCanceledException) { }
            TestAssert.True(!gotReply, "未鉴权 UDP 包应被服务器丢弃");
        }

        // 7. UDP ASSOCIATE + Redir-Host (HK)
        await using (var udpAssocHk = await OpenUdpAssociateAsync(proxyPort, "HK", "P@ssw0rd1"))
        {
            byte[] resp = await udpAssocHk.SendAndReceiveAsync(
                domain: "udp.redir.test", ip: null, (ushort)targetPort, "ping-redir"u8.ToArray());
            TestAssert.True(
                Encoding.ASCII.GetString(resp).StartsWith("UDP:HK|"),
                $"UDP Redir-Host 应路由到 HK，实际={Encoding.ASCII.GetString(resp)}");
        }

        // 8. UDP ASSOCIATE + QUIC Sniff（双包 PQ Initial 重组 + 后续 1-RTT 短头包延续路由）+ 控制连接关闭后拒绝
        IPEndPoint myUdpClientEp;
        await using (var udpAssocMy = await OpenUdpAssociateAsync(proxyPort, "MY", "P@ssw0rd2"))
        {
            myUdpClientEp = udpAssocMy.LocalEndPoint;

            byte[] dcid = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02];
            byte[] bigHello = TestPacketBuilder.BuildTlsClientHelloHandshake("quic.sniff.test", paddingExtensionLength: 1300);
            int split = 900;
            byte[] pkt1 = TestPacketBuilder.BuildEncryptedQuicInitialPacket(
                QuicSniffer.Version1, dcid, 0, 0, bigHello.AsSpan(0, split));
            byte[] pkt2 = TestPacketBuilder.BuildEncryptedQuicInitialPacket(
                QuicSniffer.Version1, dcid, 1, split, bigHello.AsSpan(split));

            // 连续发送两个分片 Initial 包
            await udpAssocMy.SendRawSocksUdpAsync(null, OrigIp, (ushort)targetPort, pkt1);
            await udpAssocMy.SendRawSocksUdpAsync(null, OrigIp, (ushort)targetPort, pkt2);

            (Socks5Address r1Addr, byte[] r1Data) = await udpAssocMy.ReceiveSocksUdpAsync();
            (Socks5Address r2Addr, byte[] r2Data) = await udpAssocMy.ReceiveSocksUdpAsync();
            TestAssert.Equal(OrigIp, r1Addr.IpAddress, "UDP 回包需保留原始目标 IP");
            TestAssert.Equal((ushort)targetPort, r1Addr.Port, "UDP 回包需保留原始目标端口");
            TestAssert.True(Encoding.ASCII.GetString(r1Data).StartsWith("UDP:MY|"), "QUIC 包1 应路由到 MY");
            TestAssert.True(Encoding.ASCII.GetString(r2Data).StartsWith("UDP:MY|"), "QUIC 包2 应路由到 MY");

            // 发送后续 QUIC 1-RTT 短头包（首字节最高位=0）
            byte[] shortHdrPkt = [0x40, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
            await udpAssocMy.SendRawSocksUdpAsync(null, OrigIp, (ushort)targetPort, shortHdrPkt);
            (_, byte[] r3Data) = await udpAssocMy.ReceiveSocksUdpAsync();
            TestAssert.True(Encoding.ASCII.GetString(r3Data).StartsWith("UDP:MY|"), "QUIC 后续 1-RTT 包应继续路由到 MY");

            // 非 QUIC 包发往不同的目标端口或直连验证（用 Direct 用户测非 QUIC 直连）
            await using var udpAssocDirect = await OpenUdpAssociateAsync(proxyPort, "Direct", "P@ssw0rd0");
            byte[] nonQuic = Encoding.ASCII.GetBytes("PLAIN-UDP-DATA");
            byte[] nonQuicResp = await udpAssocDirect.SendAndReceiveAsync(null, OrigIp, (ushort)targetPort, nonQuic);
            TestAssert.True(
                Encoding.ASCII.GetString(nonQuicResp).StartsWith("UDP:ORIG|"),
                $"非 QUIC UDP 应直连原始 IP，实际={Encoding.ASCII.GetString(nonQuicResp)}");
        }

        // 控制 TCP 连接已关闭，再用同一个源端口发 UDP 包应被拒绝
        await Task.Delay(50);
        using (var staleUdp = new UdpClient(myUdpClientEp))
        {
            byte[] pkt = BuildSocks5UdpPacket(null, OrigIp, (ushort)targetPort, "after-close"u8.ToArray());
            await staleUdp.SendAsync(pkt, new IPEndPoint(IPAddress.Loopback, proxyPort));
            using var waitCts = new CancellationTokenSource(250);
            bool gotReply = false;
            try
            {
                await staleUdp.ReceiveAsync(waitCts.Token);
                gotReply = true;
            }
            catch (OperationCanceledException) { }
            TestAssert.True(!gotReply, "TCP 控制连接断开后 UDP 包应被拒绝");
        }
    }

    private static async Task TestDisabledSniffersFallbackAsync()
    {
        await using var hkDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (HkIp, 60u) : (null, 0u));
        await using var backends = new BackendEchoCluster();
        int targetPort = backends.Port;

        var rawConfig = new AppConfig
        {
            Address = "127.0.0.1",
            Port = 0,
            Settings = new SnifferSettings
            {
                CacheSize = 100,
                SnifferHttp = false,
                SnifferTls = false,
                SnifferQuic = false
            },
            Rule = new Dictionary<string, UserRuleConfig>
            {
                ["HK"] = new()
                {
                    Password = "P@ssw0rd1",
                    Dns = [$"udp://127.0.0.1:{hkDns.UdpPort}"]
                }
            }
        };

        ValidatedConfig cfg = ConfigLoader.Validate(rawConfig, allowEphemeralPort: true);
        await using var server = new Socks5Server(cfg, log: _ => { });
        server.Start();
        int proxyPort = server.ListenPort;

        // 关闭 HTTP Sniffer 后，发往 OrigIp 的 HTTP 流量不应嗅探，直接连接 OrigIp
        string httpResp = await Socks5TcpExchangeAsync(
            proxyPort, "HK", "P@ssw0rd1",
            domain: null, ip: OrigIp, targetPort,
            Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: should.not.sniff\r\n\r\n"));
        TestAssert.True(httpResp.StartsWith("TCP:ORIG|"), $"关闭 sniffer_http 后应直连原始 IP，实际={httpResp}");

        // 关闭 TLS Sniffer 后，发往 OrigIp 的 TLS 流量不应嗅探，直接连接 OrigIp
        string tlsResp = await Socks5TcpExchangeAsync(
            proxyPort, "HK", "P@ssw0rd1",
            domain: null, ip: OrigIp, targetPort,
            TestPacketBuilder.WrapTlsRecord(TestPacketBuilder.BuildTlsClientHelloHandshake("should.not.sniff")));
        TestAssert.True(tlsResp.StartsWith("TCP:ORIG|"), $"关闭 sniffer_tls 后应直连原始 IP，实际={tlsResp}");

        // 关闭 QUIC Sniffer 后，发往 OrigIp 的 QUIC 包应直连 OrigIp
        await using var udpAssoc = await OpenUdpAssociateAsync(proxyPort, "HK", "P@ssw0rd1");
        byte[] quicPkt = TestPacketBuilder.BuildEncryptedQuicInitialPacket(
            QuicSniffer.Version1,
            [1, 2, 3, 4, 5, 6, 7, 8],
            0,
            0,
            TestPacketBuilder.BuildTlsClientHelloHandshake("should.not.sniff"));
        byte[] udpResp = await udpAssoc.SendAndReceiveAsync(null, OrigIp, (ushort)targetPort, quicPkt);
        TestAssert.True(
            Encoding.ASCII.GetString(udpResp).StartsWith("UDP:ORIG|"),
            $"关闭 sniffer_quic 后应直连原始 IP，实际={Encoding.ASCII.GetString(udpResp)}");
    }

    private static async Task TestDnsHijackEnabledAndDisabledAsync()
    {
        await using var hkDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (HkIp, 60u) : (null, 0u));
        await using var myDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (MyIp, 60u) : (null, 0u));

        // 1. 开启 dns_hijack = true：向不可达虚拟 IP 198.51.100.53:53 发送 UDP/TCP DNS 查询应被劫持到各自用户规则 DNS
        IPAddress dummyDnsIp = IPAddress.Parse("198.51.100.53");
        var hijackConfig = new AppConfig
        {
            Address = "127.0.0.1",
            Port = 0,
            Settings = new SnifferSettings
            {
                CacheSize = 1000,
                DnsHijack = true,
                DnsTimeoutMs = 3000
            },
            Rule = new Dictionary<string, UserRuleConfig>
            {
                ["HK"] = new()
                {
                    Password = "P@ssw0rd1",
                    Dns = [$"tls://127.0.0.1:{hkDns.DotPort}", $"https://127.0.0.1:{hkDns.DohPort}/profile-a"]
                },
                ["MY"] = new()
                {
                    Password = "P@ssw0rd2",
                    Dns = [$"tls://127.0.0.1:{myDns.DotPort}", $"https://127.0.0.1:{myDns.DohPort}/profile-b"]
                }
            }
        };

        ValidatedConfig cfg = ConfigLoader.Validate(hijackConfig, allowEphemeralPort: true);
        await using (var server = new Socks5Server(cfg, log: _ => { }, testDnsCertCallback: (_, _, _, _) => true))
        {
            server.Start();
            int proxyPort = server.ListenPort;

            // UDP 53 劫持测试
            await using var udpHk = await OpenUdpAssociateAsync(proxyPort, "HK", "P@ssw0rd1");
            await using var udpMy = await OpenUdpAssociateAsync(proxyPort, "MY", "P@ssw0rd2");

            byte[] hkUdpQ = Dns.DnsMessage.BuildQuery("hijack.example.com", Dns.DnsRecordType.A, 0x1122);
            await udpHk.SendRawSocksUdpAsync(null, dummyDnsIp, 53, hkUdpQ);
            (Socks5Address hkReplyAddr, byte[] hkUdpResp) = await udpHk.ReceiveSocksUdpAsync();
            TestAssert.Equal(dummyDnsIp, hkReplyAddr.IpAddress, "UDP DNS 劫持回包应保留原始目标 IP");
            TestAssert.Equal((ushort)53, hkReplyAddr.Port, "UDP DNS 劫持回包应保留原始目标端口 53");
            Dns.DnsParsedResponse hkParsed = Dns.DnsMessage.ParseResponse(hkUdpResp, 0x1122, validateTxId: true);
            TestAssert.True(hkParsed.Success && hkParsed.Addresses[0].Equals(HkIp), "HK UDP DNS 劫持应返回 HK IP");

            byte[] myUdpQ = Dns.DnsMessage.BuildQuery("hijack.example.com", Dns.DnsRecordType.A, 0x3344);
            await udpMy.SendRawSocksUdpAsync(null, dummyDnsIp, 53, myUdpQ);
            (_, byte[] myUdpResp) = await udpMy.ReceiveSocksUdpAsync();
            Dns.DnsParsedResponse myParsed = Dns.DnsMessage.ParseResponse(myUdpResp, 0x3344, validateTxId: true);
            TestAssert.True(myParsed.Success && myParsed.Addresses[0].Equals(MyIp), "MY UDP DNS 劫持应返回 MY IP");

            // TCP 53 劫持测试（同一条 TCP 连接连续两次查询）
            using var tcpClient = new TcpClient();
            await tcpClient.ConnectAsync(IPAddress.Loopback, proxyPort);
            NetworkStream tcpStream = tcpClient.GetStream();
            await Socks5AuthenticateAsync(tcpStream, "HK", "P@ssw0rd1");

            Socks5Address tcpDst = Socks5Address.FromIpEndPoint(new IPEndPoint(dummyDnsIp, 53));
            byte[] connectReq = new byte[3 + tcpDst.GetEncodedLength()];
            connectReq[0] = 0x05;
            connectReq[1] = 0x01;
            tcpDst.WriteTo(connectReq.AsSpan(3));
            await tcpStream.WriteAsync(connectReq);
            await ReadSocks5ReplyAsync(tcpStream);

            foreach (ushort tx in new ushort[] { 0x5566, 0x7788 })
            {
                byte[] tcpQ = Dns.DnsMessage.BuildQuery("tcp-hijack.example.com", Dns.DnsRecordType.A, tx);
                byte[] framedQ = new byte[2 + tcpQ.Length];
                BinaryPrimitives.WriteUInt16BigEndian(framedQ.AsSpan(0, 2), (ushort)tcpQ.Length);
                tcpQ.CopyTo(framedQ, 2);
                await tcpStream.WriteAsync(framedQ);
                await tcpStream.FlushAsync();

                byte[] lenBuf = new byte[2];
                await tcpStream.ReadExactlyAsync(lenBuf);
                int rLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                byte[] rBuf = new byte[rLen];
                await tcpStream.ReadExactlyAsync(rBuf);
                Dns.DnsParsedResponse tcpParsed = Dns.DnsMessage.ParseResponse(rBuf, tx, validateTxId: true);
                TestAssert.True(tcpParsed.Success && tcpParsed.Addresses[0].Equals(HkIp), $"HK TCP DNS 劫持 TX={tx:X4} 应返回 HK IP");
            }
        }

        // 2. 关闭 dns_hijack = false：发往 127.0.0.10:53 应直连目标 53 端口，不被规则 DNS 劫持
        using var origUdp53 = new UdpClient(new IPEndPoint(OrigIp, 53));
        var origTcp53 = new TcpListener(OrigIp, 53);
        origTcp53.Start();
        using var direct53Cts = new CancellationTokenSource();

        _ = Task.Run(async () =>
        {
            while (!direct53Cts.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult recv = await origUdp53.ReceiveAsync(direct53Cts.Token);
                    byte[] resp = BuildSimpleAResponse(recv.Buffer, OrigIp);
                    await origUdp53.SendAsync(resp, recv.RemoteEndPoint, direct53Cts.Token);
                }
                catch { break; }
            }
        });
        _ = Task.Run(async () =>
        {
            while (!direct53Cts.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await origTcp53.AcceptTcpClientAsync(direct53Cts.Token);
                    await using NetworkStream ns = c.GetStream();
                    byte[] lb = new byte[2];
                    await ns.ReadExactlyAsync(lb, direct53Cts.Token);
                    byte[] q = new byte[BinaryPrimitives.ReadUInt16BigEndian(lb)];
                    await ns.ReadExactlyAsync(q, direct53Cts.Token);
                    byte[] resp = BuildSimpleAResponse(q, OrigIp);
                    byte[] framed = new byte[2 + resp.Length];
                    BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)resp.Length);
                    resp.CopyTo(framed, 2);
                    await ns.WriteAsync(framed, direct53Cts.Token);
                }
                catch { break; }
            }
        });

        try
        {
            var noHijackConfig = new AppConfig
            {
                Address = "127.0.0.1",
                Port = 0,
                Settings = new SnifferSettings { CacheSize = 100, DnsHijack = false },
                Rule = new Dictionary<string, UserRuleConfig>
                {
                    ["HK"] = new() { Password = "P@ssw0rd1", Dns = [$"udp://127.0.0.1:{hkDns.UdpPort}"] }
                }
            };
            ValidatedConfig noHijackValidated = ConfigLoader.Validate(noHijackConfig, allowEphemeralPort: true);
            await using var noHijackServer = new Socks5Server(noHijackValidated, log: _ => { });
            noHijackServer.Start();

            await using var udpAssoc = await OpenUdpAssociateAsync(noHijackServer.ListenPort, "HK", "P@ssw0rd1");
            byte[] qUdp = Dns.DnsMessage.BuildQuery("direct53.test", Dns.DnsRecordType.A, 0x2211);
            byte[] directUdpResp = await udpAssoc.SendAndReceiveAsync(null, OrigIp, 53, qUdp);
            Dns.DnsParsedResponse parsedDirectUdp = Dns.DnsMessage.ParseResponse(directUdpResp, 0x2211, validateTxId: true);
            TestAssert.True(parsedDirectUdp.Success && parsedDirectUdp.Addresses[0].Equals(OrigIp), "dns_hijack=false 时 UDP 53 应直连原目标");

            byte[] qTcp = Dns.DnsMessage.BuildQuery("direct53.test", Dns.DnsRecordType.A, 0x3311);
            byte[] framedTcpQ = new byte[2 + qTcp.Length];
            BinaryPrimitives.WriteUInt16BigEndian(framedTcpQ.AsSpan(0, 2), (ushort)qTcp.Length);
            qTcp.CopyTo(framedTcpQ, 2);

            using var tcpClient = new TcpClient();
            await tcpClient.ConnectAsync(IPAddress.Loopback, noHijackServer.ListenPort);
            NetworkStream tcpStream = tcpClient.GetStream();
            await Socks5AuthenticateAsync(tcpStream, "HK", "P@ssw0rd1");
            Socks5Address tcpDst = Socks5Address.FromIpEndPoint(new IPEndPoint(OrigIp, 53));
            byte[] connectReq = new byte[3 + tcpDst.GetEncodedLength()];
            connectReq[0] = 0x05;
            connectReq[1] = 0x01;
            tcpDst.WriteTo(connectReq.AsSpan(3));
            await tcpStream.WriteAsync(connectReq);
            await ReadSocks5ReplyAsync(tcpStream);
            await tcpStream.WriteAsync(framedTcpQ);
            byte[] rLenBuf = new byte[2];
            await tcpStream.ReadExactlyAsync(rLenBuf);
            byte[] rData = new byte[BinaryPrimitives.ReadUInt16BigEndian(rLenBuf)];
            await tcpStream.ReadExactlyAsync(rData);
            Dns.DnsParsedResponse parsedDirectTcp = Dns.DnsMessage.ParseResponse(rData, 0x3311, validateTxId: true);
            TestAssert.True(parsedDirectTcp.Success && parsedDirectTcp.Addresses[0].Equals(OrigIp), "dns_hijack=false 时 TCP 53 应直连原目标");
        }
        finally
        {
            direct53Cts.Cancel();
            origTcp53.Stop();
        }
    }

    private static byte[] BuildSimpleAResponse(ReadOnlySpan<byte> query, IPAddress answerIp)
    {
        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(query[..2]);
        int pos = 12;
        Dns.DnsMessage.TrySkipName(query, ref pos);
        int qEnd = pos + 4;
        int qLen = qEnd - 12;

        byte[] resp = new byte[12 + qLen + 16];
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), txId);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), 1);
        query.Slice(12, qLen).CopyTo(resp.AsSpan(12));

        int aOff = 12 + qLen;
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(aOff, 2), 0xC00C);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(aOff + 2, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(aOff + 4, 2), 1);
        BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(aOff + 6, 4), 60);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(aOff + 10, 2), 4);
        answerIp.TryWriteBytes(resp.AsSpan(aOff + 12, 4), out _);
        return resp;
    }

    private static async Task TestMultiDnsFailoverAsync()
    {
        await using var healthyDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (HkIp, 60u) : (null, 0u));

        // 1. 获取一个确定关闭的端口（模拟连接拒绝 ConnectionRefused）
        int closedPort;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            closedPort = ((IPEndPoint)probe.LocalEndpoint).Port;
        }

        // 2. 启动一个黑洞 UDP 端口（只收不回包，模拟丢包超时）
        using var blackholeUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int blackholeUdpPort = ((IPEndPoint)blackholeUdp.Client.LocalEndPoint!).Port;

        // 3. 启动一个返回 SERVFAIL (RCODE=2) 的 UDP DNS 服务器
        using var servFailUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int servFailUdpPort = ((IPEndPoint)servFailUdp.Client.LocalEndPoint!).Port;

        // 4. 启动一个接受 TCP 但立刻发送非 TLS 垃圾字节的服务器（模拟 tls:// 握手失败）
        var badTlsListener = new TcpListener(IPAddress.Loopback, 0);
        badTlsListener.Start();
        int badTlsPort = ((IPEndPoint)badTlsListener.LocalEndpoint).Port;

        using var auxCts = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            while (!auxCts.IsCancellationRequested)
            {
                try { _ = await blackholeUdp.ReceiveAsync(auxCts.Token); }
                catch { break; }
            }
        });
        _ = Task.Run(async () =>
        {
            while (!auxCts.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult r = await servFailUdp.ReceiveAsync(auxCts.Token);
                    byte[] sf = Dns.DnsMessage.BuildServFail(r.Buffer);
                    await servFailUdp.SendAsync(sf, r.RemoteEndPoint, auxCts.Token);
                }
                catch { break; }
            }
        });
        _ = Task.Run(async () =>
        {
            while (!auxCts.IsCancellationRequested)
            {
                try
                {
                    using TcpClient c = await badTlsListener.AcceptTcpClientAsync(auxCts.Token);
                    await c.GetStream().WriteAsync("NOT-TLS\r\n"u8.ToArray(), auxCts.Token);
                }
                catch { break; }
            }
        });

        try
        {
            var cache = new Dns.DnsCache(100);
            const int timeoutMs = 3000;

            // 场景 1：首条 TCP 连接拒绝 + 第二条正常 UDP
            await using (var r1 = new Dns.UserDnsResolver(
                "failover-refused",
                [
                    ConfigLoader.TryParseDnsEndpoint($"tcp://127.0.0.1:{closedPort}", out var e1a, out _) ? e1a! : throw new Exception(),
                    ConfigLoader.TryParseDnsEndpoint($"udp://127.0.0.1:{healthyDns.UdpPort}", out var e1b, out _) ? e1b! : throw new Exception()
                ],
                cache,
                timeoutMs))
            {
                IPAddress[] ips = await r1.ResolveAsync("refused.failover.test", CancellationToken.None);
                TestAssert.True(ips.Length == 1 && ips[0].Equals(HkIp), "TCP 拒绝时应立即降级到健康 UDP 上游");
                byte[] rawResp = await r1.ForwardRawQueryAsync(
                    Dns.DnsMessage.BuildQuery("refused-raw.failover.test", Dns.DnsRecordType.A, 0x1001),
                    CancellationToken.None);
                Dns.DnsParsedResponse parsed = Dns.DnsMessage.ParseResponse(rawResp, 0x1001, validateTxId: true);
                TestAssert.True(parsed.Success && parsed.Addresses[0].Equals(HkIp), "ForwardRawQuery TCP 拒绝应降级成功");
            }

            // 场景 2：首条 UDP 黑洞静默丢包 + 第二条正常 TCP（验证远快于 3s 超时直接返回，不等待黑洞）
            await using (var r2 = new Dns.UserDnsResolver(
                "failover-blackhole",
                [
                    ConfigLoader.TryParseDnsEndpoint($"udp://127.0.0.1:{blackholeUdpPort}", out var e2a, out _) ? e2a! : throw new Exception(),
                    ConfigLoader.TryParseDnsEndpoint($"tcp://127.0.0.1:{healthyDns.TcpPort}", out var e2b, out _) ? e2b! : throw new Exception()
                ],
                cache,
                timeoutMs))
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                IPAddress[] ips = await r2.ResolveAsync("blackhole.failover.test", CancellationToken.None);
                sw.Stop();
                TestAssert.True(ips.Length == 1 && ips[0].Equals(HkIp), "黑洞 UDP 应降级到健康 TCP 上游");
                TestAssert.True(sw.ElapsedMilliseconds < 1500, $"黑洞降级不应等待完整超时，实际耗时={sw.ElapsedMilliseconds}ms");

                sw.Restart();
                byte[] rawResp = await r2.ForwardRawQueryAsync(
                    Dns.DnsMessage.BuildQuery("blackhole-raw.failover.test", Dns.DnsRecordType.A, 0x1002),
                    CancellationToken.None);
                sw.Stop();
                Dns.DnsParsedResponse parsed = Dns.DnsMessage.ParseResponse(rawResp, 0x1002, validateTxId: true);
                TestAssert.True(parsed.Success && parsed.Addresses[0].Equals(HkIp), "ForwardRawQuery 黑洞应降级成功");
                TestAssert.True(sw.ElapsedMilliseconds < 1500, $"ForwardRawQuery 黑洞降级不应等待超时，实际耗时={sw.ElapsedMilliseconds}ms");
            }

            // 场景 3：首条返回 SERVFAIL + 第二条返回正常记录
            await using (var r3 = new Dns.UserDnsResolver(
                "failover-servfail",
                [
                    ConfigLoader.TryParseDnsEndpoint($"udp://127.0.0.1:{servFailUdpPort}", out var e3a, out _) ? e3a! : throw new Exception(),
                    ConfigLoader.TryParseDnsEndpoint($"udp://127.0.0.1:{healthyDns.UdpPort}", out var e3b, out _) ? e3b! : throw new Exception()
                ],
                cache,
                timeoutMs))
            {
                IPAddress[] ips = await r3.ResolveAsync("servfail.failover.test", CancellationToken.None);
                TestAssert.True(ips.Length == 1 && ips[0].Equals(HkIp), "SERVFAIL 应降级到健康上游");

                byte[] rawResp = await r3.ForwardRawQueryAsync(
                    Dns.DnsMessage.BuildQuery("servfail-raw.failover.test", Dns.DnsRecordType.A, 0x1003),
                    CancellationToken.None);
                Dns.DnsParsedResponse parsed = Dns.DnsMessage.ParseResponse(rawResp, 0x1003, validateTxId: true);
                TestAssert.True(parsed.Success && parsed.Addresses[0].Equals(HkIp), "ForwardRawQuery SERVFAIL 应降级到健康上游");
            }

            // 场景 4：首条 DoT (tls://) 握手异常 + 第二条正常 DoH (https://)
            await using (var r4 = new Dns.UserDnsResolver(
                "failover-dot-doh",
                [
                    ConfigLoader.TryParseDnsEndpoint($"tls://127.0.0.1:{badTlsPort}", out var e4a, out _) ? e4a! : throw new Exception(),
                    ConfigLoader.TryParseDnsEndpoint($"https://127.0.0.1:{healthyDns.DohPort}/profile-a", out var e4b, out _) ? e4b! : throw new Exception()
                ],
                cache,
                timeoutMs,
                (_, _, _, _) => true))
            {
                IPAddress[] ips = await r4.ResolveAsync("dotfail.failover.test", CancellationToken.None);
                TestAssert.True(ips.Length == 1 && ips[0].Equals(HkIp), "DoT 握手失败应降级到 DoH 上游");

                byte[] rawResp = await r4.ForwardRawQueryAsync(
                    Dns.DnsMessage.BuildQuery("dotfail-raw.failover.test", Dns.DnsRecordType.A, 0x1004),
                    CancellationToken.None);
                Dns.DnsParsedResponse parsed = Dns.DnsMessage.ParseResponse(rawResp, 0x1004, validateTxId: true);
                TestAssert.True(parsed.Success && parsed.Addresses[0].Equals(HkIp), "ForwardRawQuery DoT 失败应降级到 DoH 上游");
            }
        }
        finally
        {
            auxCts.Cancel();
            badTlsListener.Stop();
        }
    }

    private static async Task TestRobustnessAndTimeoutsAsync()
    {
        await using var hkDns = new MockDnsSuite((_, qtype) =>
            qtype == Dns.DnsRecordType.A ? (HkIp, 60u) : (null, 0u));

        var cfg = ConfigLoader.Validate(new AppConfig
        {
            Address = "127.0.0.1",
            Port = 0,
            Settings = new SnifferSettings
            {
                CacheSize = 100,
                DnsHijack = true,
                ConnectTimeoutMs = 250,
                DnsTimeoutMs = 300
            },
            Rule = new Dictionary<string, UserRuleConfig>
            {
                ["HK"] = new() { Password = "P@ssw0rd1", Dns = [$"udp://127.0.0.1:{hkDns.UdpPort}"] }
            }
        }, allowEphemeralPort: true);

        await using var server = new Socks5Server(cfg, log: _ => { });
        server.Start();
        int proxyPort = server.ListenPort;

        // 1. Slowloris 半握手超时自动断开
        using (var slowClient = new TcpClient())
        {
            await slowClient.ConnectAsync(IPAddress.Loopback, proxyPort);
            await slowClient.GetStream().WriteAsync(new byte[] { 0x05, 0x01 }); // 不发方法字节，制造半包挂起
            byte[] buf = new byte[16];
            using var waitCts = new CancellationTokenSource(2000);
            int n = await slowClient.GetStream().ReadAsync(buf, waitCts.Token);
            TestAssert.Equal(0, n, "Slowloris 半握手连接应在超时后被服务端关闭");
        }

        // 2. 空白与超长标签 ATYP=0x03 TCP 请求应返回 0x08 而不崩溃
        foreach (string badHost in new[] { "   ", new string('a', 64) + ".com" })
        {
            using var badClient = new TcpClient();
            await badClient.ConnectAsync(IPAddress.Loopback, proxyPort);
            NetworkStream bs = badClient.GetStream();
            await Socks5AuthenticateAsync(bs, "HK", "P@ssw0rd1");

            byte[] hb = Encoding.ASCII.GetBytes(badHost);
            byte[] req = new byte[7 + hb.Length];
            req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03; req[4] = (byte)hb.Length;
            hb.CopyTo(req, 5);
            req[5 + hb.Length + 1] = 80;
            await bs.WriteAsync(req);

            byte[] hdr = new byte[4];
            await bs.ReadExactlyAsync(hdr);
            TestAssert.Equal(Socks5Constants.ReplyAddressTypeNotSupported, hdr[1], $"非法域名 '{badHost}' 应返回 0x08");
        }

        // 3. 半包 TCP DNS 劫持帧超时自动断开
        using (var halfDnsClient = new TcpClient())
        {
            await halfDnsClient.ConnectAsync(IPAddress.Loopback, proxyPort);
            NetworkStream ds = halfDnsClient.GetStream();
            await Socks5AuthenticateAsync(ds, "HK", "P@ssw0rd1");

            byte[] connect53 = [0x05, 0x01, 0x00, 0x01, 198, 51, 100, 53, 0, 53];
            await ds.WriteAsync(connect53);
            await ReadSocks5ReplyAsync(ds);

            // 只发 2 字节长度头=100，但停发正文
            await ds.WriteAsync(new byte[] { 0x00, 100, 0x01, 0x02 });
            await ds.FlushAsync();

            byte[] buf = new byte[16];
            using var waitCts = new CancellationTokenSource(3000);
            int n = await ds.ReadAsync(buf, waitCts.Token);
            TestAssert.Equal(0, n, "半包 TCP DNS 劫持请求应在空闲超时后关闭");
        }

        // 4. 高频开启/发包/立刻关闭 UDP ASSOCIATE 会话压力测试（无竞态异常或泄漏）
        for (int i = 0; i < 30; i++)
        {
            await using var udpAssoc = await OpenUdpAssociateAsync(proxyPort, "HK", "P@ssw0rd1");
            byte[] q = Dns.DnsMessage.BuildQuery($"burst{i}.test", Dns.DnsRecordType.A, (ushort)(0x2000 + i));
            await udpAssoc.SendRawSocksUdpAsync(null, IPAddress.Parse("198.51.100.53"), 53, q);
            if ((i & 1) == 0)
            {
                _ = await udpAssoc.ReceiveSocksUdpAsync();
            }
            // 奇数轮直接立即 Dispose，制造发送与关闭并发竞态
        }
    }

    private static async Task TestUdpSpoofFilterAndServerShutdownAsync()
    {
        // 1. 伪造 UDP 回包来源过滤测试
        using var realTarget = new UdpClient(new IPEndPoint(OrigIp, 0));
        using var spoofTarget = new UdpClient(new IPEndPoint(OrigIp, 0));
        int realTargetPort = ((IPEndPoint)realTarget.Client.LocalEndPoint!).Port;
        using var targetCts = new CancellationTokenSource();

        _ = Task.Run(async () =>
        {
            try
            {
                UdpReceiveResult recv = await realTarget.ReceiveAsync(targetCts.Token);
                // 先从另一端口向服务器出站口发送伪造包
                await spoofTarget.SendAsync("SPOOF"u8.ToArray(), recv.RemoteEndPoint, targetCts.Token);
                await Task.Delay(30, targetCts.Token);
                // 再从真实目标端口返回合法包
                byte[] legit = [.. "LEGIT|"u8.ToArray(), .. recv.Buffer];
                await realTarget.SendAsync(legit, recv.RemoteEndPoint, targetCts.Token);
            }
            catch { }
        });

        try
        {
            var cfg = ConfigLoader.Validate(new AppConfig
            {
                Address = "127.0.0.1",
                Port = 0,
                Settings = new SnifferSettings { CacheSize = 100 },
                Rule = new Dictionary<string, UserRuleConfig>
                {
                    ["Direct"] = new() { Password = "P@ssw0rd0", Dns = ["udp://127.0.0.1:53"] }
                }
            }, allowEphemeralPort: true);

            await using var server = new Socks5Server(cfg, log: _ => { });
            server.Start();

            await using var udpAssoc = await OpenUdpAssociateAsync(server.ListenPort, "Direct", "P@ssw0rd0");
            byte[] reply = await udpAssoc.SendAndReceiveAsync(null, OrigIp, (ushort)realTargetPort, "hello-udp"u8.ToArray());
            TestAssert.Equal("LEGIT|hello-udp", Encoding.ASCII.GetString(reply), "应只收到真实目标回包并过滤伪造包");

            // 确认 400ms 内无后续包
            using var extraCts = new CancellationTokenSource(400);
            bool gotExtra = false;
            try
            {
                await udpAssoc.ReceiveSocksUdpAsync(extraCts.Token);
                gotExtra = true;
            }
            catch (OperationCanceledException) { }
            TestAssert.True(!gotExtra, "伪造回包已被过滤，400ms 内不应再收到任何包");
        }
        finally
        {
            targetCts.Cancel();
        }

        // 2. 服务器优雅关闭测试（带活跃挂起的中继连接）
        var silentTcpTarget = new TcpListener(OrigIp, 0);
        silentTcpTarget.Start();
        int silentPort = ((IPEndPoint)silentTcpTarget.LocalEndpoint).Port;
        var heldTargets = new List<TcpClient>();
        using var silentCts = new CancellationTokenSource();
        _ = Task.Run(async () =>
        {
            while (!silentCts.IsCancellationRequested)
            {
                try
                {
                    TcpClient c = await silentTcpTarget.AcceptTcpClientAsync(silentCts.Token);
                    lock (heldTargets) heldTargets.Add(c);
                }
                catch { break; }
            }
        });

        try
        {
            var cfg = ConfigLoader.Validate(new AppConfig
            {
                Address = "127.0.0.1",
                Port = 0,
                Settings = new SnifferSettings { CacheSize = 100 },
                Rule = new Dictionary<string, UserRuleConfig>
                {
                    ["Direct"] = new() { Password = "P@ssw0rd0", Dns = ["udp://127.0.0.1:53"] }
                }
            }, allowEphemeralPort: true);

            var server = new Socks5Server(cfg, log: _ => { });
            server.Start();

            using var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, server.ListenPort);
            NetworkStream stream = client.GetStream();
            await Socks5AuthenticateAsync(stream, "Direct", "P@ssw0rd0");

            Socks5Address dst = Socks5Address.FromIpEndPoint(new IPEndPoint(OrigIp, silentPort));
            byte[] req = new byte[3 + dst.GetEncodedLength()];
            req[0] = 0x05; req[1] = 0x01; req[2] = 0x00;
            dst.WriteTo(req.AsSpan(3));
            await stream.WriteAsync(req);
            await ReadSocks5ReplyAsync(stream);

            // 发送非 HTTP/TLS 二进制包确保进入双向中继
            await stream.WriteAsync(new byte[] { 0x99, 0x00, 0x01, 0x02 });
            await stream.FlushAsync();
            await Task.Delay(50);

            var sw = System.Diagnostics.Stopwatch.StartNew();
            await server.DisposeAsync();
            sw.Stop();
            TestAssert.True(sw.ElapsedMilliseconds < 6000, $"优雅关闭应在 6s 内完成，实际={sw.ElapsedMilliseconds}ms");

            byte[] readBuf = new byte[16];
            bool disconnected = false;
            try
            {
                using var readCts = new CancellationTokenSource(1000);
                int n = await stream.ReadAsync(readBuf, readCts.Token);
                disconnected = n == 0;
            }
            catch (IOException)
            {
                disconnected = true;
            }
            TestAssert.True(disconnected, "服务端关闭后客户端连接应断开");
        }
        finally
        {
            silentCts.Cancel();
            silentTcpTarget.Stop();
            lock (heldTargets)
            {
                foreach (TcpClient c in heldTargets) c.Dispose();
            }
        }

        // 3. 端口占用抛出 SocketException 验证
        var busyListener = new TcpListener(IPAddress.Loopback, 0);
        busyListener.Start();
        int busyPort = ((IPEndPoint)busyListener.LocalEndpoint).Port;
        try
        {
            var busyCfg = ConfigLoader.Validate(new AppConfig
            {
                Address = "127.0.0.1",
                Port = busyPort,
                Settings = new SnifferSettings { CacheSize = 100 },
                Rule = new Dictionary<string, UserRuleConfig>
                {
                    ["Direct"] = new() { Password = "P@ssw0rd0", Dns = ["udp://127.0.0.1:53"] }
                }
            });

            bool threwSocketEx = false;
            try
            {
                await using var _ = new Socks5Server(busyCfg, log: _ => { });
            }
            catch (SocketException)
            {
                threwSocketEx = true;
            }
            TestAssert.True(threwSocketEx, "端口被占用时构造 Socks5Server 应抛出 SocketException");
        }
        finally
        {
            busyListener.Stop();
        }
    }

    private static async Task AssertAuthRejectedAsync(int proxyPort)
    {
        // Case 1: 只提供 NoAuth (0x00)
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, proxyPort);
            NetworkStream s = c.GetStream();
            await s.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            byte[] resp = new byte[2];
            await s.ReadExactlyAsync(resp);
            TestAssert.Equal((byte)0x05, resp[0], "SOCKS5 版本");
            TestAssert.Equal((byte)0xFF, resp[1], "无认证方法应返回 0xFF");
        }

        // Case 2: 密码错误
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, proxyPort);
            NetworkStream s = c.GetStream();
            await s.WriteAsync(new byte[] { 0x05, 0x01, 0x02 });
            byte[] mResp = new byte[2];
            await s.ReadExactlyAsync(mResp);
            TestAssert.Equal((byte)0x02, mResp[1], "协商 0x02");

            await WriteUserPassAuthAsync(s, "HK", "WrongPassword");
            byte[] authResp = new byte[2];
            await s.ReadExactlyAsync(authResp);
            TestAssert.Equal((byte)0x01, authResp[1], "错误密码应返回鉴权失败 0x01");
        }

        // Case 3: 用户不存在
        using (var c = new TcpClient())
        {
            await c.ConnectAsync(IPAddress.Loopback, proxyPort);
            NetworkStream s = c.GetStream();
            await s.WriteAsync(new byte[] { 0x05, 0x01, 0x02 });
            byte[] mResp = new byte[2];
            await s.ReadExactlyAsync(mResp);

            await WriteUserPassAuthAsync(s, "NoSuchUser", "P@ssw0rd1");
            byte[] authResp = new byte[2];
            await s.ReadExactlyAsync(authResp);
            TestAssert.Equal((byte)0x01, authResp[1], "不存在用户应返回鉴权失败 0x01");
        }
    }

    private static async Task<string> Socks5TcpExchangeAsync(
        int proxyPort,
        string user,
        string pass,
        string? domain,
        IPAddress? ip,
        int targetPort,
        byte[] payload)
    {
        using var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, proxyPort);
        NetworkStream stream = client.GetStream();

        await Socks5AuthenticateAsync(stream, user, pass);

        Socks5Address addr = domain is not null
            ? new Socks5Address(Socks5Constants.AtypDomain, domain, null, (ushort)targetPort)
            : Socks5Address.FromIpEndPoint(new IPEndPoint(ip!, targetPort));

        byte[] req = new byte[3 + addr.GetEncodedLength()];
        req[0] = 0x05;
        req[1] = 0x01; // CONNECT
        req[2] = 0x00;
        addr.WriteTo(req.AsSpan(3));
        await stream.WriteAsync(req);

        await ReadSocks5ReplyAsync(stream);

        await stream.WriteAsync(payload);
        await stream.FlushAsync();

        byte[] buf = new byte[4096];
        using var cts = new CancellationTokenSource(3000);
        int n = await stream.ReadAsync(buf, cts.Token);
        return Encoding.ASCII.GetString(buf, 0, n);
    }

    private static async Task<UdpAssociateClient> OpenUdpAssociateAsync(int proxyPort, string user, string pass)
    {
        var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, proxyPort);
        NetworkStream stream = tcp.GetStream();
        await Socks5AuthenticateAsync(stream, user, pass);

        var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        var localUdpEp = (IPEndPoint)udp.Client.LocalEndPoint!;

        Socks5Address clientAddr = Socks5Address.FromIpEndPoint(localUdpEp);
        byte[] req = new byte[3 + clientAddr.GetEncodedLength()];
        req[0] = 0x05;
        req[1] = 0x03; // UDP ASSOCIATE
        req[2] = 0x00;
        clientAddr.WriteTo(req.AsSpan(3));
        await stream.WriteAsync(req);

        Socks5Address bindAddr = await ReadSocks5ReplyAsync(stream);
        var relayEp = new IPEndPoint(bindAddr.IpAddress ?? IPAddress.Loopback, bindAddr.Port);
        return new UdpAssociateClient(tcp, udp, localUdpEp, relayEp);
    }

    private static async Task Socks5AuthenticateAsync(NetworkStream stream, string user, string pass)
    {
        await stream.WriteAsync(new byte[] { 0x05, 0x01, 0x02 });
        byte[] mResp = new byte[2];
        await stream.ReadExactlyAsync(mResp);
        TestAssert.Equal((byte)0x02, mResp[1], "服务端应选择 0x02 鉴权");

        await WriteUserPassAuthAsync(stream, user, pass);
        byte[] authResp = new byte[2];
        await stream.ReadExactlyAsync(authResp);
        TestAssert.Equal((byte)0x00, authResp[1], "鉴权应成功");
    }

    private static async Task WriteUserPassAuthAsync(Stream stream, string user, string pass)
    {
        byte[] u = Encoding.UTF8.GetBytes(user);
        byte[] p = Encoding.UTF8.GetBytes(pass);
        byte[] buf = new byte[3 + u.Length + p.Length];
        buf[0] = 0x01;
        buf[1] = (byte)u.Length;
        u.CopyTo(buf, 2);
        buf[2 + u.Length] = (byte)p.Length;
        p.CopyTo(buf, 3 + u.Length);
        await stream.WriteAsync(buf);
    }

    private static async Task<Socks5Address> ReadSocks5ReplyAsync(Stream stream)
    {
        byte[] hdr = new byte[4];
        await stream.ReadExactlyAsync(hdr);
        TestAssert.Equal((byte)0x05, hdr[0], "SOCKS5 Reply VER");
        TestAssert.Equal((byte)0x00, hdr[1], "SOCKS5 Reply REP=Succeeded");
        Socks5Address? addr = await Socks5Constants.ReadAddressAsync(stream, hdr[3], CancellationToken.None);
        TestAssert.True(addr.HasValue, "应能读取 BND.ADDR");
        return addr!.Value;
    }

    private static byte[] BuildSocks5UdpPacket(string? domain, IPAddress? ip, ushort port, byte[] payload)
    {
        Socks5Address addr = domain is not null
            ? new Socks5Address(Socks5Constants.AtypDomain, domain, null, port)
            : Socks5Address.FromIpEndPoint(new IPEndPoint(ip!, port));

        byte[] pkt = new byte[3 + addr.GetEncodedLength() + payload.Length];
        addr.WriteTo(pkt.AsSpan(3));
        payload.CopyTo(pkt, 3 + addr.GetEncodedLength());
        return pkt;
    }

    private sealed class UdpAssociateClient(
        TcpClient tcp,
        UdpClient udp,
        IPEndPoint localEp,
        IPEndPoint relayEp) : IAsyncDisposable
    {
        public IPEndPoint LocalEndPoint => localEp;

        public async Task SendRawSocksUdpAsync(string? domain, IPAddress? ip, ushort port, byte[] payload)
        {
            byte[] pkt = BuildSocks5UdpPacket(domain, ip, port, payload);
            await udp.SendAsync(pkt, relayEp);
        }

        public async Task<(Socks5Address Addr, byte[] Payload)> ReceiveSocksUdpAsync(CancellationToken ct = default)
        {
            using var timeoutCts = new CancellationTokenSource(3000);
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct, timeoutCts.Token);
            UdpReceiveResult res = await udp.ReceiveAsync(linkedCts.Token);
            bool ok = Socks5Constants.TryParseUdpDatagram(res.Buffer, out Socks5Address addr, out int offset);
            TestAssert.True(ok, "SOCKS5 UDP 回包格式应有效");
            return (addr, res.Buffer[offset..]);
        }

        public async Task<byte[]> SendAndReceiveAsync(string? domain, IPAddress? ip, ushort port, byte[] payload)
        {
            await SendRawSocksUdpAsync(domain, ip, port, payload);
            (_, byte[] data) = await ReceiveSocksUdpAsync();
            return data;
        }

        public ValueTask DisposeAsync()
        {
            udp.Dispose();
            tcp.Dispose();
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>
    /// 在 127.0.0.10 / .20 / .30 / .40 同一端口上运行各自带标签前缀的 TCP & UDP 回显后端。
    /// </summary>
    private sealed class BackendEchoCluster : IAsyncDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private readonly List<TcpListener> _tcpListeners = [];
        private readonly List<UdpClient> _udpServers = [];

        public int Port { get; }

        public BackendEchoCluster()
        {
            // 先让系统为 OrigIp 分配空闲端口，其余后端 IP 复用同号端口
            var firstTcp = new TcpListener(OrigIp, 0);
            firstTcp.Start();
            Port = ((IPEndPoint)firstTcp.LocalEndpoint).Port;

            StartBackend(firstTcp, OrigIp, "ORIG");
            StartBackend(CreateTcp(HkIp, Port), HkIp, "HK");
            StartBackend(CreateTcp(MyIp, Port), MyIp, "MY");
            StartBackend(CreateTcp(DirectIp, Port), DirectIp, "DIRECT");
        }

        private static TcpListener CreateTcp(IPAddress ip, int port)
        {
            var l = new TcpListener(ip, port);
            l.Start();
            return l;
        }

        private void StartBackend(TcpListener tcpListener, IPAddress ip, string tag)
        {
            _tcpListeners.Add(tcpListener);
            _ = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    try
                    {
                        TcpClient c = await tcpListener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                        _ = Task.Run(async () =>
                        {
                            using (c)
                            await using (NetworkStream s = c.GetStream())
                            {
                                byte[] buf = new byte[8192];
                                int n = await s.ReadAsync(buf, _cts.Token).ConfigureAwait(false);
                                if (n > 0)
                                {
                                    byte[] prefix = Encoding.ASCII.GetBytes($"TCP:{tag}|");
                                    byte[] resp = new byte[prefix.Length + n];
                                    prefix.CopyTo(resp, 0);
                                    Array.Copy(buf, 0, resp, prefix.Length, n);
                                    await s.WriteAsync(resp, _cts.Token).ConfigureAwait(false);
                                }
                            }
                        });
                    }
                    catch (OperationCanceledException) { break; }
                    catch { }
                }
            });

            var udp = new UdpClient(new IPEndPoint(ip, Port));
            _udpServers.Add(udp);
            _ = Task.Run(async () =>
            {
                while (!_cts.IsCancellationRequested)
                {
                    try
                    {
                        UdpReceiveResult recv = await udp.ReceiveAsync(_cts.Token).ConfigureAwait(false);
                        byte[] prefix = Encoding.ASCII.GetBytes($"UDP:{tag}|");
                        byte[] resp = new byte[prefix.Length + recv.Buffer.Length];
                        prefix.CopyTo(resp, 0);
                        recv.Buffer.CopyTo(resp, prefix.Length);
                        await udp.SendAsync(resp, recv.RemoteEndPoint, _cts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) { break; }
                    catch { }
                }
            });
        }

        public ValueTask DisposeAsync()
        {
            _cts.Cancel();
            foreach (TcpListener l in _tcpListeners) l.Stop();
            foreach (UdpClient u in _udpServers) u.Dispose();
            _cts.Dispose();
            return ValueTask.CompletedTask;
        }
    }
}
