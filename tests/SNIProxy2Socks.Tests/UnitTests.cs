using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Dns;
using SNIProxy2Socks.Logging;
using SNIProxy2Socks.Sniffer;
using SNIProxy2Socks.Socks5;

namespace SNIProxy2Socks.Tests;

internal static class UnitTests
{
    public static void RunAll()
    {
        TestConfigParsingAndInvalidIpv6Tolerance();
        TestDnsMessageCodecAndCompression();
        TestDnsCacheIsolationTtlAndEviction();
        TestDnsHijackHelpersAndRawCache();
        TestHttpSniffer();
        TestTlsSniffer();
        TestQuicRfc9001TestVector();
        TestQuicSnifferV1V2AndFragmentReassembly();
        TestSocks5DomainBoundaryValidation();
        TestLogThrottle();
        TestAsyncLoggerNonBlocking();
        TestHappyEyeballsInterleaveAndConnect();
        TestDnsFallbackToSystemWithoutCaching();
        TestLogLevelParsingAndFiltering();
    }

    private static void TestConfigParsingAndInvalidIpv6Tolerance()
    {
        // 使用示例配置结构（含注释、尾逗号以及一条畸形 IPv6）
        const string agentsJson = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "settings": {
                "cache_size": 10000,
                "sniffer_http": true, // 默认 true，则为开启 HTTP 嗅探
                "sniffer_tls": true, // 默认 true，则为开启 TCP TLS 嗅探
                "sniffer_quic": true, // 默认 true，则为开启 UDP QUIC 嗅探
            },
            "rule": {
                "Direct": {
                    "password": "test-pass-0",
                    "dns": [
                        "udp://114.114.114.114:53",
                        "tcp://119.29.29.29:53",
                        "udp://[2400:3200::1]:53",
                        "tcp://[2400:3200:baba13]:53",
                    ]
                },
                "HK": {
                    "password": "test-pass-1",
                    "dns": [
                        "tls://node-a.dns.example.com:853",
                        "https://dns.example.com/profile-a",
                    ]
                },
                "MY": {
                    "password": "test-pass-2",
                    "dns": [
                        "tls://node-b.dns.example.com:853",
                        "https://dns.example.com/profile-b",
                    ]
                },
            }
        }
        """;

        var warnings = new List<string>();
        ValidatedConfig cfg = ConfigLoader.Parse(agentsJson, warnings.Add);

        TestAssert.Equal(IPAddress.Loopback, cfg.ListenAddress, "ListenAddress");
        TestAssert.Equal(1080, cfg.Port, "Port");
        TestAssert.Equal(10000, cfg.Settings.CacheSize, "CacheSize");
        TestAssert.True(cfg.Settings.SnifferHttp, "SnifferHttp");
        TestAssert.True(cfg.Settings.SnifferTls, "SnifferTls");
        TestAssert.True(cfg.Settings.SnifferQuic, "SnifferQuic");
        TestAssert.True(!cfg.Settings.DnsHijack, "DnsHijack 默认应为 false");

        TestAssert.Equal(3, cfg.Rules.Count, "用户数量");
        TestAssert.Equal(3, cfg.Rules["Direct"].DnsUpstreams.Count, "Direct 有效 DNS 数量（剔除畸形 IPv6）");
        TestAssert.Equal(2, cfg.Rules["HK"].DnsUpstreams.Count, "HK DNS 数量");
        TestAssert.Equal(2, cfg.Rules["MY"].DnsUpstreams.Count, "MY DNS 数量");
        TestAssert.Equal(DnsTransportType.Tls, cfg.Rules["HK"].DnsUpstreams[0].Transport, "HK DoT");
        TestAssert.Equal(DnsTransportType.Https, cfg.Rules["HK"].DnsUpstreams[1].Transport, "HK DoH");
        TestAssert.Equal("/profile-a", cfg.Rules["HK"].DnsUpstreams[1].HttpUri!.AbsolutePath, "DoH 路径保留");
        TestAssert.True(warnings.Count >= 1, "应产生一条无效 IPv6 警告");
    }

    private static void TestDnsMessageCodecAndCompression()
    {
        byte[] query = DnsMessage.BuildQuery("www.example.com", DnsRecordType.A, 0x1234);
        TestAssert.Equal(0x1234, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(0, 2)), "TXID");
        TestAssert.Equal(1, BinaryPrimitives.ReadUInt16BigEndian(query.AsSpan(4, 2)), "QDCOUNT");

        // 构造含 CNAME + 压缩指针 + A 记录的 DNS 响应
        using var ms = new MemoryStream();
        byte[] header = new byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(0, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(2, 2), 0x8180); // QR=1, NOERROR
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(4, 2), 1); // QDCOUNT=1
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(6, 2), 2); // ANCOUNT=2
        ms.Write(header);

        // Question: www.example.com (offset 12)
        byte[] qname = [3, (byte)'w', (byte)'w', (byte)'w', 7, (byte)'e', (byte)'x', (byte)'a', (byte)'m', (byte)'p', (byte)'l', (byte)'e', 3, (byte)'c', (byte)'o', (byte)'m', 0];
        ms.Write(qname);
        ms.Write([0, 1, 0, 1]); // A IN

        // Answer 1: CNAME -> edge.example.com (offset 12 pointer + "edge" + pointer to example.com at 16)
        ms.Write([0xC0, 12]);
        ms.Write([0, 5, 0, 1]); // CNAME IN
        ms.Write([0, 0, 0, 120]); // TTL=120
        byte[] cnameData = [4, (byte)'e', (byte)'d', (byte)'g', (byte)'e', 0xC0, 16];
        ms.Write([0, (byte)cnameData.Length]);
        int cnameTargetOffset = (int)ms.Length;
        ms.Write(cnameData);

        // Answer 2: pointer to cnameTargetOffset -> A 93.184.216.34 TTL=45
        ms.Write([(byte)(0xC0 | (cnameTargetOffset >> 8)), (byte)(cnameTargetOffset & 0xFF)]);
        ms.Write([0, 1, 0, 1]); // A IN
        ms.Write([0, 0, 0, 45]); // TTL=45
        ms.Write([0, 4, 93, 184, 216, 34]);

        DnsParsedResponse parsed = DnsMessage.ParseResponse(ms.ToArray(), 0x1234, validateTxId: true);
        TestAssert.True(parsed.Success, "DNS 解析成功");
        TestAssert.Equal(1, parsed.Addresses.Count, "IP 数量");
        TestAssert.Equal(IPAddress.Parse("93.184.216.34"), parsed.Addresses[0], "解析 IP");
        TestAssert.Equal(45u, parsed.MinTtlSeconds, "取最小 TTL=45");
    }

    private static void TestDnsCacheIsolationTtlAndEviction()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.Parse("2026-01-01T00:00:00Z"));
        var cache = new DnsCache(maxSize: 2, clock);

        IPAddress hkIp = IPAddress.Parse("10.1.0.1");
        IPAddress myIp = IPAddress.Parse("10.2.0.1");
        IPAddress thirdIp = IPAddress.Parse("10.3.0.1");

        // 多用户隔离测试
        cache.Set("HK", "example.com", [hkIp], ttlSeconds: 30);
        cache.Set("MY", "example.com", [myIp], ttlSeconds: 60);

        TestAssert.True(cache.TryGet("HK", "EXAMPLE.COM", out IPAddress[] hkGot), "HK 命中");
        TestAssert.Equal(hkIp, hkGot[0], "HK 返回 HK IP");
        TestAssert.True(cache.TryGet("MY", "example.com", out IPAddress[] myGot), "MY 命中");
        TestAssert.Equal(myIp, myGot[0], "MY 返回 MY IP");

        // 超出 cache_size (2) 淘汰最老的 HK/example.com
        cache.Set("Direct", "other.com", [thirdIp], ttlSeconds: 60);
        TestAssert.Equal(2, cache.Count, "缓存条数严格不超过 cache_size");
        TestAssert.True(!cache.TryGet("HK", "example.com", out _), "最老的 HK/example.com 应被淘汰");
        TestAssert.True(cache.TryGet("MY", "example.com", out _), "MY/example.com 仍保留");
        TestAssert.True(cache.TryGet("Direct", "other.com", out _), "Direct/other.com 保留");

        // TTL 过期测试
        clock.Advance(TimeSpan.FromSeconds(59));
        TestAssert.True(cache.TryGet("MY", "example.com", out _), "59s 时未过期");
        clock.Advance(TimeSpan.FromSeconds(1));
        TestAssert.True(!cache.TryGet("MY", "example.com", out _), "60s 时应过期失效");

        // TTL=0 不缓存
        cache.Set("HK", "zero.com", [hkIp], ttlSeconds: 0);
        TestAssert.True(!cache.TryGet("HK", "zero.com", out _), "TTL=0 不得进入缓存");
    }

    private static void TestDnsHijackHelpersAndRawCache()
    {
        ValidatedConfig hijackCfg = ConfigLoader.Parse("""
        {
            "address": "127.0.0.1",
            "port": 1080,
            "settings": { "dns_hijack": true },
            "rule": { "Direct": { "password": "p", "dns": ["udp://1.1.1.1:53"] } }
        }
        """);
        TestAssert.True(hijackCfg.Settings.DnsHijack, "显式开启 dns_hijack=true");

        byte[] q = DnsMessage.BuildQuery("Hijack.Test", DnsRecordType.AAAA, 0x4567);
        TestAssert.True(DnsMessage.LooksLikeQuery(q), "应识别为 DNS 请求");
        TestAssert.True(
            DnsMessage.TryParseQueryQuestion(q, out ushort txId, out string qname, out ushort qtype, out ushort qclass),
            "应解析出 Question");
        TestAssert.Equal((ushort)0x4567, txId, "解析 TXID");
        TestAssert.Equal("hijack.test", qname, "规范化 QNAME");
        TestAssert.Equal((ushort)DnsRecordType.AAAA, qtype, "QTYPE=AAAA");
        TestAssert.Equal((ushort)1, qclass, "QCLASS=IN");

        byte[] servFail = DnsMessage.BuildServFail(q);
        TestAssert.True(!DnsMessage.LooksLikeQuery(servFail), "SERVFAIL 响应不应识别为请求");
        TestAssert.True(
            DnsMessage.TryExtractMinAnswerTtl(servFail, out _, out byte sfRcode, out _),
            "SERVFAIL 响应应可提取头部");
        TestAssert.Equal((byte)2, sfRcode, "SERVFAIL RCODE=2");
        TestAssert.Equal((ushort)0x4567, BinaryPrimitives.ReadUInt16BigEndian(servFail.AsSpan(0, 2)), "SERVFAIL 保留 TXID");

        // 测试 Raw 缓存与 IP 缓存共享 cache_size 上限及最老淘汰
        var clock = new FakeTimeProvider(DateTimeOffset.Parse("2026-01-01T00:00:00Z"));
        var cache = new DnsCache(maxSize: 2, clock);
        byte[] fakeRespHk = [0x00, 0x01, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
        byte[] fakeRespMy = [0x00, 0x02, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];

        cache.SetRaw("HK", "a.com", (ushort)DnsRecordType.A, fakeRespHk, 30);
        cache.SetRaw("MY", "a.com", (ushort)DnsRecordType.A, fakeRespMy, 60);
        TestAssert.True(cache.TryGetRaw("HK", "a.com", (ushort)DnsRecordType.A, out byte[] gotHk), "HK Raw 命中");
        TestAssert.Equal((byte)0x01, gotHk[1], "HK Raw 内容");

        // 写入第 3 条（IP 解析缓存）应淘汰最老的 HK Raw 条目
        cache.Set("Direct", "b.com", [IPAddress.Loopback], 60);
        TestAssert.Equal(2, cache.Count, "总缓存条数不超过 cache_size");
        TestAssert.True(!cache.TryGetRaw("HK", "a.com", (ushort)DnsRecordType.A, out _), "最老 Raw 条目被淘汰");
        TestAssert.True(cache.TryGetRaw("MY", "a.com", (ushort)DnsRecordType.A, out _), "MY Raw 条目仍存在");

        clock.Advance(TimeSpan.FromSeconds(60));
        TestAssert.True(!cache.TryGetRaw("MY", "a.com", (ushort)DnsRecordType.A, out _), "MY Raw 条目 60s 过期");
    }

    private static void TestHttpSniffer()
    {
        byte[] valid = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nhOsT: Example.COM:8443\r\nUser-Agent: test\r\n\r\n");
        SniffResult res = HttpSniffer.Sniff(valid);
        TestAssert.Equal(SniffStatus.Matched, res.Status, "HTTP 标准请求匹配");
        TestAssert.Equal("example.com", res.Domain, "HTTP Host 去端口转小写");

        byte[] partial = Encoding.ASCII.GetBytes("GE");
        TestAssert.Equal(SniffStatus.NeedMoreData, HttpSniffer.Sniff(partial).Status, "HTTP 方法前缀 NeedMoreData");

        byte[] partialHeader = Encoding.ASCII.GetBytes("POST /api HTTP/1.1\r\nUser-Agent: x\r\n");
        TestAssert.Equal(SniffStatus.NeedMoreData, HttpSniffer.Sniff(partialHeader).Status, "未到 Host 且无空行 NeedMoreData");

        byte[] ipHost = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n");
        TestAssert.Equal(SniffStatus.NotMatched, HttpSniffer.Sniff(ipHost).Status, "IPv4 Host 应拒绝");

        byte[] ipv6Host = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n");
        TestAssert.Equal(SniffStatus.NotMatched, HttpSniffer.Sniff(ipv6Host).Status, "IPv6 Host 应拒绝");

        byte[] binary = [0x00, 0x01, 0xFF, 0xFE, 0x10];
        TestAssert.Equal(SniffStatus.NotMatched, HttpSniffer.Sniff(binary).Status, "非 HTTP 二进制拒绝");
    }

    private static void TestTlsSniffer()
    {
        byte[] hello = TestPacketBuilder.BuildTlsClientHelloHandshake("api.github.com");
        byte[] singleRecord = TestPacketBuilder.WrapTlsRecord(hello);

        SniffResult r1 = TlsSniffer.Sniff(singleRecord);
        TestAssert.Equal(SniffStatus.Matched, r1.Status, "单 TLS Record 匹配");
        TestAssert.Equal("api.github.com", r1.Domain, "TLS SNI 提取");

        // 半截包 -> NeedMoreData
        SniffResult rPartial = TlsSniffer.Sniff(singleRecord.AsSpan(0, 15));
        TestAssert.Equal(SniffStatus.NeedMoreData, rPartial.Status, "半截 TLS ClientHello NeedMoreData");

        // 多 Record 分片重组测试（将 ClientHello 拆为两段 0x16 Record）
        int split = hello.Length / 2;
        byte[] rec1 = TestPacketBuilder.WrapTlsRecord(hello.AsSpan(0, split));
        byte[] rec2 = TestPacketBuilder.WrapTlsRecord(hello.AsSpan(split));
        byte[] multiRecord = [.. rec1, .. rec2];
        SniffResult rMulti = TlsSniffer.Sniff(multiRecord);
        TestAssert.Equal(SniffStatus.Matched, rMulti.Status, "多 TLS Record 分片重组匹配");
        TestAssert.Equal("api.github.com", rMulti.Domain, "多 Record TLS SNI");

        // SNI 含 IP 地址应被拒绝
        byte[] ipSniHello = TestPacketBuilder.WrapTlsRecord(TestPacketBuilder.BuildTlsClientHelloHandshake("1.1.1.1"));
        TestAssert.Equal(SniffStatus.NotMatched, TlsSniffer.Sniff(ipSniHello).Status, "TLS IP SNI 拒绝");
    }

    private static void TestQuicRfc9001TestVector()
    {
        // RFC 9001 Appendix A.1 官方测试向量:
        // DCID: 8394c8f03e515708
        byte[] dcid = Convert.FromHexString("8394c8f03e515708");
        QuicSniffer.DeriveInitialKeys(
            QuicSniffer.Version1,
            dcid,
            out byte[] initialSecret,
            out byte[] clientInitialSecret,
            out byte[] key,
            out byte[] iv,
            out byte[] hp);

        TestAssert.BytesEqual(
            Convert.FromHexString("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"),
            initialSecret,
            "RFC 9001 A.1 initial_secret");
        TestAssert.BytesEqual(
            Convert.FromHexString("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"),
            clientInitialSecret,
            "RFC 9001 A.1 client_initial_secret");
        TestAssert.BytesEqual(
            Convert.FromHexString("1f369613dd76d5467730efcbe3b1a22d"),
            key,
            "RFC 9001 A.1 client key");
        TestAssert.BytesEqual(
            Convert.FromHexString("fa044b2f42a3fd3b46fb255c"),
            iv,
            "RFC 9001 A.1 client iv");
        TestAssert.BytesEqual(
            Convert.FromHexString("9f50449e04a0e810283a1e9933adedd2"),
            hp,
            "RFC 9001 A.1 client hp");
    }

    private static void TestQuicSnifferV1V2AndFragmentReassembly()
    {
        byte[] dcid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        byte[] hello = TestPacketBuilder.BuildTlsClientHelloHandshake("quic.example.org");

        // QUIC v1 单包解密嗅探
        byte[] quicV1 = TestPacketBuilder.BuildEncryptedQuicInitialPacket(
            QuicSniffer.Version1, dcid, packetNumber: 0, cryptoOffset: 0, hello);
        SniffResult v1Res = QuicSniffer.Sniff(quicV1);
        TestAssert.Equal(SniffStatus.Matched, v1Res.Status, "QUIC v1 嗅探命中");
        TestAssert.Equal("quic.example.org", v1Res.Domain, "QUIC v1 SNI");

        // QUIC v2 单包解密嗅探
        byte[] quicV2 = TestPacketBuilder.BuildEncryptedQuicInitialPacket(
            QuicSniffer.Version2, dcid, packetNumber: 1, cryptoOffset: 0, hello);
        SniffResult v2Res = QuicSniffer.Sniff(quicV2);
        TestAssert.Equal(SniffStatus.Matched, v2Res.Status, "QUIC v2 嗅探命中");
        TestAssert.Equal("quic.example.org", v2Res.Domain, "QUIC v2 SNI");

        // 模拟 PQ 大 ClientHello 跨 2 个 QUIC Initial 包分片重组
        byte[] bigHello = TestPacketBuilder.BuildTlsClientHelloHandshake("pq.example.net", paddingExtensionLength: 1300);
        int split = 900;
        byte[] pkt1 = TestPacketBuilder.BuildEncryptedQuicInitialPacket(
            QuicSniffer.Version1, dcid, packetNumber: 0, cryptoOffset: 0, bigHello.AsSpan(0, split));
        byte[] pkt2 = TestPacketBuilder.BuildEncryptedQuicInitialPacket(
            QuicSniffer.Version1, dcid, packetNumber: 1, cryptoOffset: split, bigHello.AsSpan(split));

        QuicSniffOutput out1 = QuicSniffer.SniffWithFragments(pkt1);
        TestAssert.Equal(SniffStatus.NeedMoreData, out1.SniffResult.Status, "PQ 包 1 需要更多数据");

        QuicSniffOutput out2 = QuicSniffer.SniffWithFragments(pkt2);
        var assembler = new QuicCryptoAssembler();
        foreach (QuicCryptoFragment f in out1.CryptoFragments!) assembler.Add(f);
        foreach (QuicCryptoFragment f in out2.CryptoFragments!) assembler.Add(f);
        SniffResult combined = assembler.TrySniff();
        TestAssert.Equal(SniffStatus.Matched, combined.Status, "PQ 双包重组嗅探命中");
        TestAssert.Equal("pq.example.net", combined.Domain, "PQ 双包重组 SNI");
    }

    private static void TestSocks5DomainBoundaryValidation()
    {
        // 空白域名与超长标签 (>63) 的 ATYP=0x03 UDP 报文应直接拒绝，不得抛异常或空引用
        byte[] blankDomainPkt = [0, 0, 0, 0x03, 3, (byte)' ', (byte)' ', (byte)' ', 0, 53, 1, 2, 3];
        TestAssert.True(
            !Socks5.Socks5Constants.TryParseUdpDatagram(blankDomainPkt, out _, out _),
            "空白 ATYP=0x03 UDP 域名应拒绝");

        string tooLongLabel = new string('a', 64) + ".com";
        byte[] longBytes = Encoding.ASCII.GetBytes(tooLongLabel);
        byte[] longDomainPkt = new byte[7 + longBytes.Length + 2];
        longDomainPkt[3] = 0x03;
        longDomainPkt[4] = (byte)longBytes.Length;
        longBytes.CopyTo(longDomainPkt, 5);
        longDomainPkt[5 + longBytes.Length + 1] = 53;
        TestAssert.True(
            !Socks5.Socks5Constants.TryParseUdpDatagram(longDomainPkt, out _, out _),
            "超长标签 ATYP=0x03 UDP 域名应拒绝");

        // QuicCryptoAssembler 超出 MaxFragments 不应崩溃
        var assembler = new QuicCryptoAssembler();
        for (int i = 0; i < 100; i++)
        {
            assembler.Add(new QuicCryptoFragment(i * 4, [1, 2, 3, 4]));
        }
        TestAssert.Equal(SniffStatus.NotMatched, assembler.TrySniff().Status, "无 ClientHello 的满片段应安全返回 NotMatched");
    }

    private static void TestLogThrottle()
    {
        long fakeMs = 0;
        var throttle = new LogThrottle(TimeSpan.FromSeconds(5), () => fakeMs);

        // 首次应放行，suppressed 为 0
        TestAssert.True(throttle.TryAcquire(out long sup1), "首次调用应放行");
        TestAssert.Equal(0L, sup1, "首次 suppressed=0");

        // 间隔内多次调用应被抑制
        fakeMs = 1000;
        TestAssert.True(!throttle.TryAcquire(out _), "1s 时应抑制");
        fakeMs = 4999;
        TestAssert.True(!throttle.TryAcquire(out _), "4.999s 时应抑制");

        // 达到 5000ms 后应再次放行，且 suppressed == 2
        fakeMs = 5000;
        TestAssert.True(throttle.TryAcquire(out long sup2), "5s 时应放行");
        TestAssert.Equal(2L, sup2, "应统计期间被抑制的 2 条");

        // 下一个窗口再次放行时 suppressed 重置为 0
        fakeMs = 10000;
        TestAssert.True(throttle.TryAcquire(out long sup3), "10s 时应放行");
        TestAssert.Equal(0L, sup3, "重置后 suppressed=0");
    }

    private static void TestAsyncLoggerNonBlocking()
    {
        TextWriter originalOut = Console.Out;
        Console.SetOut(TextWriter.Null);
        try
        {
            var logger = new AsyncLogger();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < 20000; i++)
            {
                logger.Log($"burst log line #{i}");
            }
            sw.Stop();
            TestAssert.True(sw.ElapsedMilliseconds < 1000, $"20000 次非阻塞 Log 应在 1s 内返回，实际={sw.ElapsedMilliseconds}ms");

            logger.DisposeAsync().AsTask().GetAwaiter().GetResult();
            // Dispose 后再调用 Log 不得抛异常
            logger.Log("after dispose should be ignored safely");
        }
        finally
        {
            Console.SetOut(originalOut);
        }
    }

    private static void TestHappyEyeballsInterleaveAndConnect()
    {
        // 1. 地址交替排序、IPv4-mapped 归一化、去重与上限截断
        IPAddress[] raw =
        [
            IPAddress.Parse("::ffff:1.1.1.1"),
            IPAddress.Parse("1.1.1.1"),
            IPAddress.Parse("2606:4700::1"),
            IPAddress.Parse("8.8.8.8"),
            IPAddress.Parse("2001:4860::1"),
            IPAddress.Parse("9.9.9.9")
        ];

        IPAddress[] v4First = HappyEyeballsConnector.InterleaveAddresses(raw, preferIpv6: false);
        TestAssert.Equal(5, v4First.Length, "去重后应有 5 个地址");
        TestAssert.Equal("1.1.1.1", v4First[0].ToString(), "v4First[0]");
        TestAssert.Equal("2606:4700::1", v4First[1].ToString(), "v4First[1]");
        TestAssert.Equal("8.8.8.8", v4First[2].ToString(), "v4First[2]");
        TestAssert.Equal("2001:4860::1", v4First[3].ToString(), "v4First[3]");
        TestAssert.Equal("9.9.9.9", v4First[4].ToString(), "v4First[4]");

        IPAddress[] v6First = HappyEyeballsConnector.InterleaveAddresses(raw, preferIpv6: true);
        TestAssert.Equal("2606:4700::1", v6First[0].ToString(), "v6First[0]");
        TestAssert.Equal("1.1.1.1", v6First[1].ToString(), "v6First[1]");

        var many = new List<IPAddress>(24);
        for (int i = 1; i <= 24; i++)
        {
            many.Add(IPAddress.Parse($"10.0.0.{i}"));
        }
        IPAddress[] capped = HappyEyeballsConnector.InterleaveAddresses(many);
        TestAssert.Equal(HappyEyeballsConnector.MaxCandidates, capped.Length, "候选地址应受 MaxCandidates 上限限制");

        // 2. 真实错峰竞速连接：首 IP (127.0.0.1) 未监听，次 IP (127.0.0.2) 正常监听
        IPAddress slowOrClosedIp = IPAddress.Loopback;
        IPAddress healthyIp = IPAddress.Parse("127.0.0.2");
        using var listener = new TcpListener(healthyIp, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task<Socket> acceptTask = listener.AcceptSocketAsync();

        var sw = Stopwatch.StartNew();
        (Socket? wonSock, byte okReply) = HappyEyeballsConnector
            .ConnectAsync([slowOrClosedIp, healthyIp], (ushort)port, 4000, 80, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        sw.Stop();

        TestAssert.True(wonSock is not null, "Happy Eyeballs 应快速选中可用 IP");
        TestAssert.Equal(Socks5Constants.ReplySucceeded, okReply, "Happy Eyeballs 应返回 ReplySucceeded");
        TestAssert.True(
            ((IPEndPoint)wonSock!.RemoteEndPoint!).Address.Equals(healthyIp),
            $"应连向 {healthyIp}，实际={wonSock.RemoteEndPoint}");
        TestAssert.True(sw.ElapsedMilliseconds < 1200, $"竞速连接耗时应小于 1200ms，实际={sw.ElapsedMilliseconds}ms");
        wonSock.Dispose();
        try
        {
            using Socket serverSide = acceptTask.WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        }
        catch
        {
        }

        // 3. 全部候选拒绝连接时返回非 0 SOCKS5 失败码
        int closedPort;
        using (var tmp = new TcpListener(IPAddress.Loopback, 0))
        {
            tmp.Start();
            closedPort = ((IPEndPoint)tmp.LocalEndpoint).Port;
        }

        (Socket? failSock, byte failReply) = HappyEyeballsConnector
            .ConnectAsync([slowOrClosedIp, healthyIp], (ushort)closedPort, 1500, 40, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        TestAssert.True(failSock is null, "全部端口关闭时不应返回 Socket");
        TestAssert.True(failReply != Socks5Constants.ReplySucceeded, "全部失败时应返回非成功 SOCKS5 应答码");

        // 4. 配置项 happy_eyeballs_delay_ms 解析与越界 clamp
        const string delayJsonValid = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "settings": { "happy_eyeballs_delay_ms": 120 },
            "rule": { "u": { "password": "p", "dns": [ "udp://1.1.1.1:53" ] } }
        }
        """;
        var w1 = new List<string>();
        ValidatedConfig cfg1 = ConfigLoader.Parse(delayJsonValid, w1.Add);
        TestAssert.Equal(120, cfg1.Settings.HappyEyeballsDelayMs, "合法 happy_eyeballs_delay_ms 应保留");
        TestAssert.Equal(0, w1.Count, "合法值不应触发告警");

        const string delayJsonClamp = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "settings": { "happy_eyeballs_delay_ms": 9999 },
            "rule": { "u": { "password": "p", "dns": [ "udp://1.1.1.1:53" ] } }
        }
        """;
        var w2 = new List<string>();
        ValidatedConfig cfg2 = ConfigLoader.Parse(delayJsonClamp, w2.Add);
        TestAssert.Equal(5000, cfg2.Settings.HappyEyeballsDelayMs, "超大 happy_eyeballs_delay_ms 应截断到 5000");
        TestAssert.Equal(1, w2.Count, "越界值应触发 1 条英文告警");
        TestAssert.True(!w2[0].Any(c => c is >= '\u4e00' and <= '\u9fff'), "新增告警不得包含中文");

        // 5. 流式 RFC 8305 v2：优先族 (IPv4) 先到即刻建连，不被慢次优族 (IPv6 2000ms) 阻塞
        using var v4StreamListener = new TcpListener(IPAddress.Loopback, 0);
        v4StreamListener.Start();
        int v4StreamPort = ((IPEndPoint)v4StreamListener.LocalEndpoint).Port;
        Task<Socket> v4Accept = v4StreamListener.AcceptSocketAsync();

        var fastV4Task = Task.FromResult(new[] { IPAddress.Loopback });
        var slowV6Task = Task.Run(async () =>
        {
            await Task.Delay(2000).ConfigureAwait(false);
            return new[] { IPAddress.IPv6Loopback };
        });

        var swStream = Stopwatch.StartNew();
        (Socket? streamSock, byte streamReply, bool streamResolved) = HappyEyeballsConnector
            .ConnectWithDnsAsync(fastV4Task, slowV6Task, (ushort)v4StreamPort, 4000, 100, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        swStream.Stop();

        TestAssert.True(streamSock is not null && streamResolved, "优先族先到时应立即建连成功");
        TestAssert.Equal(Socks5Constants.ReplySucceeded, streamReply, "流式建连应返回 ReplySucceeded");
        TestAssert.True(swStream.ElapsedMilliseconds < 500, $"不应等待慢速 IPv6 任务，实际={swStream.ElapsedMilliseconds}ms");
        streamSock!.Dispose();
        try
        {
            using Socket accepted = v4Accept.WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        }
        catch
        {
        }

        // 6. Resolution Delay：次优族 (IPv6) 先到且不可用，优先族 (127.0.0.2) 120ms 后到达并动态胜出
        using var delayedV4Listener = new TcpListener(healthyIp, 0);
        delayedV4Listener.Start();
        int delayedV4Port = ((IPEndPoint)delayedV4Listener.LocalEndpoint).Port;
        Task<Socket> delayedV4Accept = delayedV4Listener.AcceptSocketAsync();

        var fastV6DeadTask = Task.FromResult(new[] { IPAddress.IPv6Loopback });
        var delayedV4Task = Task.Run(async () =>
        {
            await Task.Delay(120).ConfigureAwait(false);
            return new[] { healthyIp };
        });

        var swDelay = Stopwatch.StartNew();
        (Socket? delayedSock, byte delayedReply, bool delayedResolved) = HappyEyeballsConnector
            .ConnectWithDnsAsync(
                delayedV4Task,
                fastV6DeadTask,
                (ushort)delayedV4Port,
                connectTimeoutMs: 4000,
                attemptDelayMs: 80,
                CancellationToken.None,
                resolutionDelayMs: 50)
            .GetAwaiter()
            .GetResult();
        swDelay.Stop();

        TestAssert.True(delayedSock is not null && delayedResolved, "后到达的可用优先族应动态接纳并胜出");
        TestAssert.Equal(Socks5Constants.ReplySucceeded, delayedReply, "Resolution Delay 动态建连应返回成功");
        TestAssert.True(
            ((IPEndPoint)delayedSock!.RemoteEndPoint!).Address.Equals(healthyIp),
            $"应连向动态到达的 {healthyIp}，实际={delayedSock.RemoteEndPoint}");
        TestAssert.True(swDelay.ElapsedMilliseconds < 1000, $"Resolution Delay 竞速应小于 1000ms，实际={swDelay.ElapsedMilliseconds}ms");
        delayedSock.Dispose();
        try
        {
            using Socket accepted2 = delayedV4Accept.WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult();
        }
        catch
        {
        }

        // 7. 双栈均返回空数组时应立即返回 ResolvedAnyAddress=false
        (Socket? emptySock, byte emptyReply, bool emptyResolved) = HappyEyeballsConnector
            .ConnectWithDnsAsync(
                Task.FromResult(Array.Empty<IPAddress>()),
                Task.FromResult(Array.Empty<IPAddress>()),
                80,
                2000,
                50,
                CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        TestAssert.True(emptySock is null && !emptyResolved, "双栈均空时 ResolvedAnyAddress 应为 false");
        TestAssert.Equal(Socks5Constants.ReplyHostUnreachable, emptyReply, "双栈均空应返回 ReplyHostUnreachable");

        // 8. ConnectHostAsync 验证（IP 字面量 + localhost 系统 DNS 双栈解析）
        using var hostListener = new TcpListener(IPAddress.Loopback, 0);
        hostListener.Start();
        int hostPort = ((IPEndPoint)hostListener.LocalEndpoint).Port;

        Task<Socket> acceptHost1 = hostListener.AcceptSocketAsync();
        (Socket? litSock, byte litReply) = HappyEyeballsConnector
            .ConnectHostAsync("127.0.0.1", (ushort)hostPort, 3000, 100, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        TestAssert.True(litSock is not null && litReply == Socks5Constants.ReplySucceeded, "ConnectHostAsync IP 字面量应成功");
        litSock!.Dispose();
        try { using Socket s1 = acceptHost1.WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult(); } catch { }

        Task<Socket> acceptHost2 = hostListener.AcceptSocketAsync();
        (Socket? dnsSock, byte dnsReply) = HappyEyeballsConnector
            .ConnectHostAsync("localhost", (ushort)hostPort, 3000, 100, CancellationToken.None)
            .GetAwaiter()
            .GetResult();
        TestAssert.True(dnsSock is not null && dnsReply == Socks5Constants.ReplySucceeded, "ConnectHostAsync localhost 应成功");
        dnsSock!.Dispose();
        try { using Socket s2 = acceptHost2.WaitAsync(TimeSpan.FromSeconds(1)).GetAwaiter().GetResult(); } catch { }
    }

    private static void TestDnsFallbackToSystemWithoutCaching()
    {
        // 1. 配置默认 false，显式设为 true 可正确解析
        const string cfgDefaultJson = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "rule": { "u": { "password": "p", "dns": [ "udp://1.1.1.1:53" ] } }
        }
        """;
        ValidatedConfig cfgDefault = ConfigLoader.Parse(cfgDefaultJson);
        TestAssert.True(!cfgDefault.Settings.DnsFallbackSystem, "dns_fallback_system 默认应为 false");

        const string cfgOnJson = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "settings": { "dns_fallback_system": true },
            "rule": { "u": { "password": "p", "dns": [ "udp://1.1.1.1:53" ] } }
        }
        """;
        ValidatedConfig cfgOn = ConfigLoader.Parse(cfgOnJson);
        TestAssert.True(cfgOn.Settings.DnsFallbackSystem, "dns_fallback_system 显式设为 true 应生效");

        // 2. 关闭开关时：无上游返回空，不调用系统 DNS
        int sysCallCountOff = 0;
        var cacheOff = new DnsCache(100);
        var resolverOff = new UserDnsResolver(
            "u",
            Array.Empty<DnsUpstreamEndpoint>(),
            cacheOff,
            1000,
            fallbackToSystemDns: false,
            systemDnsLookup: (_, _, _) =>
            {
                Interlocked.Increment(ref sysCallCountOff);
                return Task.FromResult(new[] { IPAddress.Parse("9.9.9.9") });
            });
        try
        {
            IPAddress[] offRes = resolverOff.ResolveAsync("fallback.example.com", CancellationToken.None).GetAwaiter().GetResult();
            TestAssert.Equal(0, offRes.Length, "关闭系统 DNS 回退时无上游应返回空");
            TestAssert.Equal(0, sysCallCountOff, "关闭回退时不得调用系统 DNS");
        }
        finally
        {
            resolverOff.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        // 3. 开启开关且无上游：触发系统 DNS 回退且绝对不写入缓存
        int sysCallCountOn = 0;
        var cacheOn = new DnsCache(100);
        var resolverOn = new UserDnsResolver(
            "u",
            Array.Empty<DnsUpstreamEndpoint>(),
            cacheOn,
            1000,
            fallbackToSystemDns: true,
            systemDnsLookup: (_, family, _) =>
            {
                Interlocked.Increment(ref sysCallCountOn);
                return Task.FromResult(family == AddressFamily.InterNetwork
                    ? new[] { IPAddress.Parse("198.51.100.10") }
                    : new[] { IPAddress.Parse("2001:db8::10") });
            });

        try
        {
            IPAddress[] fb1 = resolverOn.ResolveAsync("fallback.example.com", CancellationToken.None).GetAwaiter().GetResult();
            TestAssert.Equal(2, fb1.Length, "回退应返回双栈系统 DNS IP");
            TestAssert.Equal("198.51.100.10", fb1[0].ToString(), "回退结果 IPv4 在前");
            TestAssert.Equal("2001:db8::10", fb1[1].ToString(), "回退结果 IPv6 在后");
            TestAssert.Equal(0, cacheOn.Count, "系统 DNS 回退结果绝对不得写入缓存");
            TestAssert.True(!cacheOn.TryGet("u", "fallback.example.com", out _), "TryGet 不应命中系统 DNS 回退域名");

            int callsAfterFirst = sysCallCountOn;
            IPAddress[] fb2 = resolverOn.ResolveAsync("fallback.example.com", CancellationToken.None).GetAwaiter().GetResult();
            TestAssert.Equal(2, fb2.Length, "第二次回退应再次返回结果");
            TestAssert.True(sysCallCountOn > callsAfterFirst, "因未缓存，第二次请求应再次调用系统 DNS");
            TestAssert.Equal(0, cacheOn.Count, "多次回退后缓存仍应保持为空");

            DnsResolutionHandle handleFb = resolverOn.StartResolve("stream-fallback.example.com");
            TestAssert.True(!handleFb.IsCached, "系统回退未缓存域名 StartResolve 不应标记 IsCached");
            IPAddress[] streamV4 = handleFb.IPv4Task.GetAwaiter().GetResult();
            IPAddress[] streamV6 = handleFb.IPv6Task.GetAwaiter().GetResult();
            TestAssert.Equal(1, streamV4.Length, "StartResolve IPv4 应拿到回退结果");
            TestAssert.Equal(1, streamV6.Length, "StartResolve IPv6 应拿到回退结果");
            TestAssert.Equal(0, cacheOn.Count, "StartResolve 系统回退同样不得写缓存");
        }
        finally
        {
            resolverOn.DisposeAsync().AsTask().GetAwaiter().GetResult();
        }

        // 4. 开启开关但规则上游单栈（仅 A）成功：直接采用规则结果写缓存，不触发系统 DNS
        // 5. 开启开关且规则上游双栈全部失败（SERVFAIL）：回退系统 DNS，且不写入缓存
        using var mockDnsUdp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int mockDnsPort = ((IPEndPoint)mockDnsUdp.Client.LocalEndPoint!).Port;
        bool returnFailureForAll = false;
        using var dnsLoopCts = new CancellationTokenSource();
        Task dnsServerTask = Task.Run(async () =>
        {
            while (!dnsLoopCts.IsCancellationRequested)
            {
                UdpReceiveResult recv;
                try
                {
                    recv = await mockDnsUdp.ReceiveAsync(dnsLoopCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    break;
                }

                byte[] req = recv.Buffer;
                if (!DnsMessage.TryParseQueryQuestion(req, out ushort txId, out _, out ushort qtype, out _))
                {
                    continue;
                }

                byte[] resp;
                int questionEnd = 12;
                while (questionEnd < req.Length && req[questionEnd] != 0)
                {
                    questionEnd += 1 + req[questionEnd];
                }
                int qBytesLen = Math.Min(req.Length, questionEnd + 5) - 12;

                if (!Volatile.Read(ref returnFailureForAll) && qtype == (ushort)DnsRecordType.A)
                {
                    resp = new byte[12 + qBytesLen + 16];
                    req.AsSpan(12, qBytesLen).CopyTo(resp.AsSpan(12));
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), txId);
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), 0x8180); // NOERROR
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), 1);
                    int ansOff = 12 + qBytesLen;
                    resp[ansOff] = 0xC0;
                    resp[ansOff + 1] = 0x0C;
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(ansOff + 2, 2), 1);
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(ansOff + 4, 2), 1);
                    BinaryPrimitives.WriteUInt32BigEndian(resp.AsSpan(ansOff + 6, 4), 120);
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(ansOff + 10, 2), 4);
                    new byte[] { 10, 10, 10, 1 }.CopyTo(resp.AsSpan(ansOff + 12));
                }
                else
                {
                    resp = new byte[12 + qBytesLen];
                    req.AsSpan(12, qBytesLen).CopyTo(resp.AsSpan(12));
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), txId);
                    ushort flags = Volatile.Read(ref returnFailureForAll) ? (ushort)0x8182 : (ushort)0x8180;
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), flags);
                    BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
                }

                await mockDnsUdp.SendAsync(resp, recv.RemoteEndPoint, dnsLoopCts.Token).ConfigureAwait(false);
            }
        });

        try
        {
            ConfigLoader.TryParseDnsEndpoint($"udp://127.0.0.1:{mockDnsPort}", out DnsUpstreamEndpoint? mockEp, out string? epErr);
            TestAssert.True(mockEp is not null, $"测试 DNS 端点应有效: {epErr}");

            int sysCallsWithRule = 0;
            var cacheRule = new DnsCache(100);
            var resolverRule = new UserDnsResolver(
                "u",
                [mockEp!],
                cacheRule,
                1500,
                fallbackToSystemDns: true,
                systemDnsLookup: (_, family, _) =>
                {
                    Interlocked.Increment(ref sysCallsWithRule);
                    return Task.FromResult(family == AddressFamily.InterNetwork
                        ? new[] { IPAddress.Parse("203.0.113.77") }
                        : Array.Empty<IPAddress>());
                });

            try
            {
                IPAddress[] ruleOk = resolverRule.ResolveAsync("rule-v4-only.example.com", CancellationToken.None).GetAwaiter().GetResult();
                TestAssert.Equal(1, ruleOk.Length, "规则单栈 A 成功时应返回规则 IP");
                TestAssert.Equal("10.10.10.1", ruleOk[0].ToString(), "应返回规则 DNS IP");
                TestAssert.Equal(0, sysCallsWithRule, "规则单栈成功不得误触发系统 DNS 回退");
                TestAssert.Equal(1, cacheRule.Count, "规则 DNS 成功应正常写入缓存");

                Volatile.Write(ref returnFailureForAll, true);
                IPAddress[] ruleFailFallback = resolverRule.ResolveAsync("rule-dead.example.com", CancellationToken.None).GetAwaiter().GetResult();
                TestAssert.Equal(1, ruleFailFallback.Length, "规则双栈均失败时应触发系统 DNS 回退");
                TestAssert.Equal("203.0.113.77", ruleFailFallback[0].ToString(), "应返回系统 DNS 回退 IP");
                TestAssert.True(sysCallsWithRule > 0, "规则双栈失败应调用系统 DNS");
                TestAssert.Equal(1, cacheRule.Count, "规则失败后的系统 DNS 回退结果绝对不得写入缓存");
                TestAssert.True(!cacheRule.TryGet("u", "rule-dead.example.com", out _), "失败回退域名不得出现在缓存中");
            }
            finally
            {
                resolverRule.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        }
        finally
        {
            dnsLoopCts.Cancel();
            mockDnsUdp.Dispose();
            try { dnsServerTask.Wait(500); } catch { }
        }
    }

    private static void TestLogLevelParsingAndFiltering()
    {
        // 1. 等级字符串与别名解析
        TestAssert.True(LogLevelParser.TryParse("DEBUG", out LogLevel lv) && lv == LogLevel.Debug, "DEBUG 解析");
        TestAssert.True(LogLevelParser.TryParse(" dbg ", out lv) && lv == LogLevel.Debug, "dbg 解析");
        TestAssert.True(LogLevelParser.TryParse("Info", out lv) && lv == LogLevel.Info, "Info 解析");
        TestAssert.True(LogLevelParser.TryParse("warning", out lv) && lv == LogLevel.Warn, "warning 解析");
        TestAssert.True(LogLevelParser.TryParse("err", out lv) && lv == LogLevel.Error, "err 解析");
        TestAssert.True(LogLevelParser.TryParse("silent", out lv) && lv == LogLevel.Silent, "silent 解析");
        TestAssert.True(LogLevelParser.TryParse("off", out lv) && lv == LogLevel.Silent, "off 解析");
        TestAssert.True(!LogLevelParser.TryParse("verbose", out _), "非法等级应返回 false");

        // 2. 配置默认与非法回退告警
        const string defaultJson = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "rule": { "u": { "password": "p", "dns": [ "udp://1.1.1.1:53" ] } }
        }
        """;
        ValidatedConfig cfgDefault = ConfigLoader.Parse(defaultJson);
        TestAssert.Equal(LogLevel.Info, cfgDefault.LogLevel, "默认 log_level 应为 Info");
        TestAssert.Equal("info", cfgDefault.Settings.LogLevel, "Settings.LogLevel 默认应为 info");

        const string warnJson = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "settings": { "log_level": "WARNING" },
            "rule": { "u": { "password": "p", "dns": [ "udp://1.1.1.1:53" ] } }
        }
        """;
        var wValid = new List<string>();
        ValidatedConfig cfgWarn = ConfigLoader.Parse(warnJson, wValid.Add);
        TestAssert.Equal(LogLevel.Warn, cfgWarn.LogLevel, "WARNING 应解析为 Warn");
        TestAssert.Equal("warn", cfgWarn.Settings.LogLevel, "Settings.LogLevel 应规范化为 warn");
        TestAssert.Equal(0, wValid.Count, "合法 log_level 不应告警");

        const string badJson = """
        {
            "address": "127.0.0.1",
            "port": 1080,
            "settings": { "log_level": "trace" },
            "rule": { "u": { "password": "p", "dns": [ "udp://1.1.1.1:53" ] } }
        }
        """;
        var wBad = new List<string>();
        ValidatedConfig cfgBad = ConfigLoader.Parse(badJson, wBad.Add);
        TestAssert.Equal(LogLevel.Info, cfgBad.LogLevel, "非法 log_level 应回退 Info");
        TestAssert.Equal(1, wBad.Count, "非法 log_level 应产生 1 条告警");
        TestAssert.True(!wBad[0].Any(c => c is >= '\u4e00' and <= '\u9fff'), "log_level 告警不得包含中文");

        // 3. ServerLogger 过滤逻辑
        var warnMsgs = new List<string>();
        var warnLogger = new ServerLogger(LogLevel.Warn, warnMsgs.Add);
        TestAssert.True(!warnLogger.IsEnabled(LogLevel.Debug), "Warn 级别下 Debug 应关闭");
        TestAssert.True(!warnLogger.IsEnabled(LogLevel.Info), "Warn 级别下 Info 应关闭");
        TestAssert.True(warnLogger.IsEnabled(LogLevel.Warn), "Warn 级别下 Warn 应开启");
        TestAssert.True(warnLogger.IsEnabled(LogLevel.Error), "Warn 级别下 Error 应开启");
        warnLogger.Debug("d");
        warnLogger.Info("i");
        warnLogger.Warn("w");
        warnLogger.Error("e");
        warnLogger.LogRaw("DBG raw");
        warnLogger.LogRaw("ERR raw");
        TestAssert.Equal(3, warnMsgs.Count, "Warn 级别应只放行 Warn 与 Error");
        TestAssert.Equal("WARN w", warnMsgs[0], "Warn 前缀");
        TestAssert.Equal("ERR e", warnMsgs[1], "Error 前缀");
        TestAssert.Equal("ERR raw", warnMsgs[2], "LogRaw ERR 前缀");

        var silentMsgs = new List<string>();
        var silentLogger = new ServerLogger(LogLevel.Silent, silentMsgs.Add);
        silentLogger.Debug("d");
        silentLogger.Info("i");
        silentLogger.Warn("w");
        silentLogger.Error("e");
        TestAssert.Equal(0, silentMsgs.Count, "Silent 级别下不得输出任何日志");

        // 4. AsyncLogger Silent 与 Debug 级别端到端输出验证
        TextWriter originalOut = Console.Out;
        var sw = new StringWriter();
        Console.SetOut(sw);
        try
        {
            var asyncSilent = new AsyncLogger(LogLevel.Silent);
            asyncSilent.Log(LogLevel.Error, "should not appear");
            asyncSilent.Log("ERR should not appear");
            asyncSilent.DisposeAsync().AsTask().GetAwaiter().GetResult();
            TestAssert.Equal(string.Empty, sw.ToString().Trim(), "AsyncLogger Silent 模式不得有输出");

            var asyncDebug = new AsyncLogger(LogLevel.Debug);
            asyncDebug.Log(LogLevel.Debug, "dbg-msg");
            asyncDebug.Log("WARN warn-msg");
            asyncDebug.DisposeAsync().AsTask().GetAwaiter().GetResult();
            string outText = sw.ToString();
            TestAssert.True(outText.Contains("DBG dbg-msg", StringComparison.Ordinal), "Debug 模式应输出 DBG 日志");
            TestAssert.True(outText.Contains("WARN warn-msg", StringComparison.Ordinal), "Debug 模式应保留 WARN 前缀日志");
        }
        finally
        {
            Console.SetOut(originalOut);
        }
    }
}
