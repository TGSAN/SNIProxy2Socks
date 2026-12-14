using System.Buffers;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Dns;
using SNIProxy2Socks.Logging;
using SNIProxy2Socks.Sniffer;

namespace SNIProxy2Socks.Socks5;

internal readonly record struct UdpFlowKey(byte Atyp, string TargetKey, ushort Port);

/// <summary>
/// 单端口多用户 SOCKS5 UDP 中继管理器（含严格会话鉴权与 QUIC SNI 嗅探路由）。
/// </summary>
internal sealed class UdpRelayManager : IAsyncDisposable
{
    private const int MaxUdpPacketSize = 65535;
    private const int QuicReassemblyTimeoutMs = 150;
    private const int MaxQuicPendingPerSession = 64;
    private const int MaxQuicPacketsPerBuffer = 8;
    private const int MaxInflightPerSession = 1024;

    private readonly Socket _udpSocket;
    private readonly SnifferSettings _settings;
    private readonly ServerLogger _logger;
    private readonly CancellationTokenSource _cts = new();
    private readonly LogThrottle _unauthLogThrottle = new(TimeSpan.FromSeconds(5));
    private readonly LogThrottle _overloadLogThrottle = new(TimeSpan.FromSeconds(5));

    private readonly Lock _sessionLock = new();
    private readonly List<UdpSession> _pendingSessions = [];
    private readonly ConcurrentDictionary<IPEndPoint, UdpSession> _boundSessions = new();
    private readonly ConcurrentDictionary<long, UdpSession> _allSessions = new();
    private long _nextSessionId;

    private Task? _receiveTask;
    private Task? _cleanupTask;

    public int ListenPort { get; }

    public UdpRelayManager(IPAddress listenAddress, int port, SnifferSettings settings, ServerLogger logger)
    {
        _settings = settings;
        _logger = logger;

        _udpSocket = new Socket(listenAddress.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (listenAddress.Equals(IPAddress.IPv6Any))
        {
            _udpSocket.DualMode = true;
        }
        Socks5Constants.DisableUdpConnReset(_udpSocket);
        _udpSocket.Bind(new IPEndPoint(listenAddress, port));
        ListenPort = ((IPEndPoint)_udpSocket.LocalEndPoint!).Port;
    }

    public void Start()
    {
        _receiveTask = Task.Run(() => ReceiveLoopAsync(_cts.Token));
        _cleanupTask = Task.Run(() => CleanupLoopAsync(_cts.Token));
    }

    public async Task HandleUdpAssociateAsync(
        Socket tcpClientSocket,
        NetworkStream tcpStream,
        UserContext user,
        Socks5Address declaredClientAddr,
        CancellationToken serverCt)
    {
        IPAddress tcpRemoteIp = tcpClientSocket.RemoteEndPoint is IPEndPoint rep
            ? Socks5Constants.NormalizeAddress(rep.Address)
            : IPAddress.Loopback;

        IPAddress? declaredIp = declaredClientAddr.IpAddress is not null
            ? Socks5Constants.NormalizeAddress(declaredClientAddr.IpAddress)
            : null;
        if (declaredIp is not null && (declaredIp.Equals(IPAddress.Any) || declaredIp.Equals(IPAddress.IPv6Any)))
        {
            declaredIp = null;
        }

        long sessionId = Interlocked.Increment(ref _nextSessionId);
        var session = new UdpSession(
            sessionId,
            user,
            tcpRemoteIp,
            declaredIp,
            declaredClientAddr.Port);

        RegisterPendingSession(session);
        try
        {
            Socks5Address bindAddr = Socks5Constants.GetSafeBindAddress(tcpClientSocket, ListenPort);
            await Socks5Constants.SendReplyAsync(tcpStream, Socks5Constants.ReplySucceeded, bindAddr, serverCt)
                .ConfigureAwait(false);
            if (_logger.IsEnabled(LogLevel.Debug))
            {
                _logger.Debug($"udp assoc user={user.UserName} client={tcpRemoteIp}");
            }

            // 保持监控 TCP 控制连接；一旦客户端关闭 TCP 连接则立即撤销该 UDP 关联会话
            byte[] drainBuf = new byte[64];
            while (!serverCt.IsCancellationRequested)
            {
                int n = await tcpStream.ReadAsync(drainBuf, serverCt).ConfigureAwait(false);
                if (n == 0)
                {
                    break;
                }
            }
        }
        finally
        {
            CloseSession(session);
        }
    }

    private void RegisterPendingSession(UdpSession session)
    {
        _allSessions[session.SessionId] = session;
        lock (_sessionLock)
        {
            _pendingSessions.Add(session);
        }
    }

    private void CloseSession(UdpSession session)
    {
        if (!_allSessions.TryRemove(session.SessionId, out _))
        {
            return;
        }

        lock (_sessionLock)
        {
            _pendingSessions.Remove(session);
            if (session.NormalizedBoundEndPoint is not null)
            {
                _boundSessions.TryRemove(session.NormalizedBoundEndPoint, out _);
            }
        }

        session.Dispose();
    }

    private UdpSession? TryMatchSession(IPEndPoint rawSender)
    {
        IPAddress normIp = Socks5Constants.NormalizeAddress(rawSender.Address);
        var normEp = new IPEndPoint(normIp, rawSender.Port);

        if (_boundSessions.TryGetValue(normEp, out UdpSession? bound))
        {
            bound.Touch();
            return bound;
        }

        lock (_sessionLock)
        {
            if (_boundSessions.TryGetValue(normEp, out bound))
            {
                bound.Touch();
                return bound;
            }

            // 1. 优先精确匹配声明端口或 TCP 来源 IP + 声明端口
            UdpSession? matched = null;
            for (int i = 0; i < _pendingSessions.Count; i++)
            {
                UdpSession candidate = _pendingSessions[i];
                bool ipMatches = normIp.Equals(candidate.TcpRemoteIp)
                    || (candidate.DeclaredIp is not null && normIp.Equals(candidate.DeclaredIp));
                if (ipMatches && candidate.DeclaredPort == rawSender.Port && candidate.DeclaredPort != 0)
                {
                    matched = candidate;
                    _pendingSessions.RemoveAt(i);
                    break;
                }
            }

            // 2. 其次匹配通配端口 (DeclaredPort == 0)
            if (matched is null)
            {
                for (int i = 0; i < _pendingSessions.Count; i++)
                {
                    UdpSession candidate = _pendingSessions[i];
                    bool ipMatches = normIp.Equals(candidate.TcpRemoteIp)
                        || (candidate.DeclaredIp is not null && normIp.Equals(candidate.DeclaredIp));
                    if (ipMatches && candidate.DeclaredPort == 0)
                    {
                        matched = candidate;
                        _pendingSessions.RemoveAt(i);
                        break;
                    }
                }
            }

            if (matched is not null)
            {
                matched.BindClient(rawSender, normEp);
                _boundSessions[normEp] = matched;
                matched.Touch();
            }

            return matched;
        }
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        byte[] recvBuf = new byte[MaxUdpPacketSize];
        EndPoint anyRemote = _udpSocket.AddressFamily == AddressFamily.InterNetworkV6
            ? new IPEndPoint(IPAddress.IPv6Any, 0)
            : new IPEndPoint(IPAddress.Any, 0);

        while (!ct.IsCancellationRequested)
        {
            SocketReceiveFromResult result;
            try
            {
                result = await _udpSocket.ReceiveFromAsync(recvBuf, SocketFlags.None, anyRemote, ct)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException ex)
            {
                if (ct.IsCancellationRequested
                    || ex.SocketErrorCode is SocketError.OperationAborted
                        or SocketError.Interrupted
                        or SocketError.NotSocket)
                {
                    break;
                }
                continue;
            }

            if (result.RemoteEndPoint is not IPEndPoint senderEp || result.ReceivedBytes < 4)
            {
                continue;
            }

            UdpSession? session = TryMatchSession(senderEp);
            if (session is null)
            {
                if (_unauthLogThrottle.TryAcquire(out long suppressed))
                {
                    string extra = suppressed > 0 ? $" (+{suppressed})" : string.Empty;
                    _logger.Warn($"udp unauthenticated {senderEp}{extra}");
                }
                continue;
            }

            if (!Socks5Constants.TryParseUdpDatagram(
                recvBuf.AsSpan(0, result.ReceivedBytes),
                out Socks5Address dstAddr,
                out int payloadOffset))
            {
                continue;
            }

            if (!session.TryEnterInflight(MaxInflightPerSession))
            {
                if (_overloadLogThrottle.TryAcquire(out long suppressed))
                {
                    string extra = suppressed > 0 ? $" (+{suppressed})" : string.Empty;
                    _logger.Warn($"udp inflight limit user={session.User.UserName}{extra}");
                }
                continue;
            }

            byte[] payloadCopy = recvBuf.AsSpan(payloadOffset, result.ReceivedBytes - payloadOffset).ToArray();
            _ = ProcessWithInflightAsync(session, dstAddr, payloadCopy);
        }
    }

    private async Task ProcessWithInflightAsync(UdpSession session, Socks5Address dstAddr, byte[] payload)
    {
        try
        {
            await ProcessClientDatagramAsync(session, dstAddr, payload).ConfigureAwait(false);
        }
        finally
        {
            session.ExitInflight();
        }
    }

    private async Task ProcessClientDatagramAsync(UdpSession session, Socks5Address dstAddr, byte[] payload)
    {
        if (!session.TryGetCancellationToken(out CancellationToken sessionToken) || _cts.IsCancellationRequested)
        {
            return;
        }

        // DNS 劫持：开启 dns_hijack、目标端口为 53 且载荷为 DNS 查询报文时，直接由规则 DNS 上游响应
        if (_settings.DnsHijack && dstAddr.Port == 53 && DnsMessage.LooksLikeQuery(payload))
        {
            await HandleHijackedUdpDnsAsync(session, dstAddr, payload, sessionToken).ConfigureAwait(false);
            return;
        }

        UdpFlowKey flowKey = CreateFlowKey(dstAddr);
        UdpFlowGate gate = session.GetOrCreateGate(flowKey);
        bool lockAcquired = false;

        try
        {
            await gate.Lock.WaitAsync(sessionToken).ConfigureAwait(false);
            lockAcquired = true;

            if (session.IsDisposed)
            {
                return;
            }

            if (session.Flows.TryGetValue(flowKey, out UdpOutboundFlow? existingFlow))
            {
                existingFlow.Touch();
                await existingFlow.SendAsync(payload, sessionToken).ConfigureAwait(false);
                return;
            }

            // 情况 1：Redir-Host 目标
            if (dstAddr.HasRedirHost)
            {
                IPAddress[] ips = await session.User.Resolver.ResolveAsync(dstAddr.Domain!, sessionToken)
                    .ConfigureAwait(false);
                if (ips.Length == 0)
                {
                    _logger.Warn($"udp dns failed user={session.User.UserName} host={dstAddr.Domain}");
                    return;
                }

                UdpOutboundFlow? flow = CreateAndStartFlow(session, flowKey, dstAddr, ips[0]);
                if (flow is not null)
                {
                    if (_logger.IsEnabled(LogLevel.Debug))
                    {
                        _logger.Debug($"udp user={session.User.UserName} host={dstAddr.Domain}:{dstAddr.Port} -> {ips[0]}");
                    }
                    await flow.SendAsync(payload, sessionToken).ConfigureAwait(false);
                }
                return;
            }

            // 情况 2：无 Redir-Host（原始 IP），判断是否需要 QUIC 嗅探
            IPAddress origIp = dstAddr.IpAddress!;
            if (_settings.SnifferQuic && QuicSniffer.LooksLikeInitialPacket(payload))
            {
                QuicSniffOutput quicOut = QuicSniffer.SniffWithFragments(payload);
                if (quicOut.SniffResult.Status == SniffStatus.Matched)
                {
                    await RouteSniffedQuicAsync(
                        session,
                        flowKey,
                        dstAddr,
                        quicOut.SniffResult.Domain!,
                        [payload],
                        sessionToken).ConfigureAwait(false);
                    return;
                }

                if (quicOut.SniffResult.Status == SniffStatus.NeedMoreData
                    && quicOut.Dcid is not null
                    && quicOut.CryptoFragments is not null)
                {
                    string dcidHex = Convert.ToHexString(quicOut.Dcid);
                    QuicPendingBuffer? pending = session.GetOrCreateQuicBuffer(
                        dcidHex,
                        dstAddr,
                        MaxQuicPendingPerSession,
                        timerCt => FlushQuicTimeoutAsync(session, flowKey, dcidHex, timerCt));

                    if (pending is not null)
                    {
                        pending.BufferedPackets.Add(payload);
                        foreach (QuicCryptoFragment frag in quicOut.CryptoFragments)
                        {
                            pending.Assembler.Add(frag);
                        }

                        SniffResult combined = pending.Assembler.TrySniff();
                        if (combined.Status == SniffStatus.Matched)
                        {
                            if (session.TryRemoveQuicBuffer(dcidHex, out QuicPendingBuffer? removed))
                            {
                                removed?.Dispose();
                            }

                            await RouteSniffedQuicAsync(
                                session,
                                flowKey,
                                dstAddr,
                                combined.Domain!,
                                pending.BufferedPackets,
                                sessionToken).ConfigureAwait(false);
                            return;
                        }

                        if (pending.BufferedPackets.Count >= MaxQuicPacketsPerBuffer)
                        {
                            // 超过单 DCID 分片上限，直接按原始 IP 刷出全部缓冲包，防止无限积压
                            if (session.TryRemoveQuicBuffer(dcidHex, out QuicPendingBuffer? overflowed))
                            {
                                overflowed?.Dispose();
                            }

                            UdpOutboundFlow? fallbackFlow = CreateAndStartFlow(session, flowKey, dstAddr, origIp);
                            if (fallbackFlow is not null)
                            {
                                foreach (byte[] pkt in pending.BufferedPackets)
                                {
                                    await fallbackFlow.SendAsync(pkt, sessionToken).ConfigureAwait(false);
                                }
                            }
                        }
                        return;
                    }
                }
            }

            // 无法嗅探、超限或非 QUIC：通过原始 IP 地址由本机直接发出
            UdpOutboundFlow? directFlow = CreateAndStartFlow(session, flowKey, dstAddr, origIp);
            if (directFlow is not null)
            {
                if (_logger.IsEnabled(LogLevel.Debug))
                {
                    _logger.Debug($"udp user={session.User.UserName} raw={origIp}:{dstAddr.Port}");
                }
                await directFlow.SendAsync(payload, sessionToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // 会话或服务结束
        }
        catch (ObjectDisposedException)
        {
            // 并发关闭
        }
        catch (Exception ex)
        {
            _logger.Error($"udp forward user={session.User.UserName} dst={dstAddr}: {ex.Message}");
        }
        finally
        {
            if (lockAcquired)
            {
                gate.Lock.Release();
            }
        }
    }

    private async Task HandleHijackedUdpDnsAsync(
        UdpSession session,
        Socks5Address originalDstAddr,
        byte[] payload,
        CancellationToken sessionToken)
    {
        try
        {
            if (_logger.IsEnabled(LogLevel.Debug))
            {
                _logger.Debug($"udp dns hijack user={session.User.UserName} dst={originalDstAddr}");
            }
            byte[] dnsResp = await session.User.Resolver.ForwardRawQueryAsync(payload, sessionToken)
                .ConfigureAwait(false);

            IPEndPoint? clientEp = session.RawBoundEndPoint;
            if (clientEp is null || session.IsDisposed)
            {
                return;
            }

            int hdrLen = 3 + originalDstAddr.GetEncodedLength();
            byte[] packet = new byte[hdrLen + dnsResp.Length];
            originalDstAddr.WriteTo(packet.AsSpan(3));
            dnsResp.CopyTo(packet, hdrLen);

            await _udpSocket.SendToAsync(packet, SocketFlags.None, clientEp, sessionToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // 会话关闭
        }
        catch (ObjectDisposedException)
        {
            // 会话关闭
        }
        catch (Exception ex)
        {
            _logger.Error($"udp dns hijack user={session.User.UserName} dst={originalDstAddr}: {ex.Message}");
        }
    }

    private async Task RouteSniffedQuicAsync(
        UdpSession session,
        UdpFlowKey flowKey,
        Socks5Address originalDstAddr,
        string domain,
        List<byte[]> packets,
        CancellationToken sessionToken)
    {
        IPAddress[] ips = await session.User.Resolver.ResolveAsync(domain, sessionToken).ConfigureAwait(false);
        if (ips.Length == 0)
        {
            _logger.Warn($"udp dns failed user={session.User.UserName} quic={domain}");
            return;
        }

        UdpOutboundFlow? flow = CreateAndStartFlow(session, flowKey, originalDstAddr, ips[0]);
        if (flow is null)
        {
            return;
        }

        if (_logger.IsEnabled(LogLevel.Debug))
        {
            _logger.Debug($"udp user={session.User.UserName} quic={domain}:{originalDstAddr.Port} -> {ips[0]}");
        }

        foreach (byte[] pkt in packets)
        {
            await flow.SendAsync(pkt, sessionToken).ConfigureAwait(false);
        }
    }

    private async Task FlushQuicTimeoutAsync(
        UdpSession session,
        UdpFlowKey flowKey,
        string dcidHex,
        CancellationToken timerToken)
    {
        try
        {
            await Task.Delay(QuicReassemblyTimeoutMs, timerToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        if (!session.TryGetCancellationToken(out CancellationToken sessionToken)
            || !session.TryGetGate(flowKey, out UdpFlowGate? gate)
            || gate is null)
        {
            return;
        }

        bool lockAcquired = false;
        try
        {
            await gate.Lock.WaitAsync(sessionToken).ConfigureAwait(false);
            lockAcquired = true;

            if (session.IsDisposed || !session.TryRemoveQuicBuffer(dcidHex, out QuicPendingBuffer? pending) || pending is null)
            {
                return;
            }

            using (pending)
            {
                if (session.Flows.TryGetValue(flowKey, out UdpOutboundFlow? flow))
                {
                    foreach (byte[] pkt in pending.BufferedPackets)
                    {
                        await flow.SendAsync(pkt, sessionToken).ConfigureAwait(false);
                    }
                    return;
                }

                // 超时未能重组出 SNI，回退原始 IP 刷出
                IPAddress fallbackIp = pending.OriginalDstAddr.IpAddress!;
                UdpOutboundFlow? directFlow = CreateAndStartFlow(session, flowKey, pending.OriginalDstAddr, fallbackIp);
                if (directFlow is not null)
                {
                    foreach (byte[] pkt in pending.BufferedPackets)
                    {
                        await directFlow.SendAsync(pkt, sessionToken).ConfigureAwait(false);
                    }
                }
            }
        }
        catch
        {
            // 会话关闭忽略
        }
        finally
        {
            if (lockAcquired)
            {
                gate.Lock.Release();
            }
        }
    }

    private UdpOutboundFlow? CreateAndStartFlow(
        UdpSession session,
        UdpFlowKey flowKey,
        Socks5Address originalDstAddr,
        IPAddress targetIp)
    {
        IPAddress normalizedTarget = Socks5Constants.NormalizeAddress(targetIp);
        var targetEndPoint = new IPEndPoint(normalizedTarget, originalDstAddr.Port);

        var flow = new UdpOutboundFlow(
            session,
            flowKey,
            originalDstAddr,
            targetEndPoint,
            _udpSocket,
            _logger);

        if (!session.TryRegisterFlow(flowKey, flow, out UdpOutboundFlow? replaced))
        {
            flow.Dispose();
            return null;
        }

        replaced?.Dispose();
        flow.StartReceiveLoop();
        return flow;
    }

    private static UdpFlowKey CreateFlowKey(Socks5Address dstAddr)
    {
        string targetKey = dstAddr.HasRedirHost
            ? dstAddr.Domain!
            : dstAddr.IpAddress!.ToString();
        return new UdpFlowKey(dstAddr.Atyp, targetKey, dstAddr.Port);
    }

    private async Task CleanupLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(15), ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            long timeoutMs = _settings.UdpSessionTimeoutSeconds * 1000L;
            long now = Environment.TickCount64;

            foreach (UdpSession session in _allSessions.Values)
            {
                foreach ((UdpFlowKey key, UdpOutboundFlow flow) in session.Flows)
                {
                    if (now - flow.LastActiveTick > timeoutMs)
                    {
                        if (session.RemoveFlowIfSame(key, flow))
                        {
                            flow.Dispose();
                        }
                        session.TryCleanupIdleGate(key);
                    }
                }
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();

        foreach (UdpSession session in _allSessions.Values)
        {
            session.Dispose();
        }
        _allSessions.Clear();
        _boundSessions.Clear();
        lock (_sessionLock)
        {
            _pendingSessions.Clear();
        }

        _udpSocket.Dispose();

        if (_receiveTask is not null)
        {
            try { await _receiveTask.ConfigureAwait(false); } catch { }
        }
        if (_cleanupTask is not null)
        {
            try { await _cleanupTask.ConfigureAwait(false); } catch { }
        }

        _cts.Dispose();
    }

    private sealed class UdpFlowGate
    {
        public SemaphoreSlim Lock { get; } = new(1, 1);
    }

    private sealed class QuicPendingBuffer(
        Socks5Address originalDstAddr,
        CancellationTokenSource timerCts) : IDisposable
    {
        private int _disposed;

        public Socks5Address OriginalDstAddr { get; } = originalDstAddr;
        public QuicCryptoAssembler Assembler { get; } = new();
        public List<byte[]> BufferedPackets { get; } = [];

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try { timerCts.Cancel(); } catch { }
            timerCts.Dispose();
        }
    }

    private sealed class UdpSession : IDisposable
    {
        private readonly Lock _stateLock = new();
        private readonly CancellationTokenSource _cts = new();
        private readonly ConcurrentDictionary<UdpFlowKey, UdpFlowGate> _gates = new();
        private readonly ConcurrentDictionary<string, QuicPendingBuffer> _quicPending = new(StringComparer.Ordinal);
        private int _disposed;
        private int _inflight;

        public UdpSession(
            long sessionId,
            UserContext user,
            IPAddress tcpRemoteIp,
            IPAddress? declaredIp,
            ushort declaredPort)
        {
            SessionId = sessionId;
            User = user;
            TcpRemoteIp = tcpRemoteIp;
            DeclaredIp = declaredIp;
            DeclaredPort = declaredPort;
            LastActiveTick = Environment.TickCount64;
        }

        public long SessionId { get; }
        public UserContext User { get; }
        public IPAddress TcpRemoteIp { get; }
        public IPAddress? DeclaredIp { get; }
        public ushort DeclaredPort { get; }
        public IPEndPoint? RawBoundEndPoint { get; private set; }
        public IPEndPoint? NormalizedBoundEndPoint { get; private set; }
        public long LastActiveTick { get; private set; }
        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;
        public ConcurrentDictionary<UdpFlowKey, UdpOutboundFlow> Flows { get; } = new();

        public bool TryEnterInflight(int max)
        {
            if (Interlocked.Increment(ref _inflight) > max)
            {
                Interlocked.Decrement(ref _inflight);
                return false;
            }
            return true;
        }

        public void ExitInflight() => Interlocked.Decrement(ref _inflight);

        public bool TryGetCancellationToken(out CancellationToken token)
        {
            lock (_stateLock)
            {
                if (_disposed != 0)
                {
                    token = CancellationToken.None;
                    return false;
                }

                token = _cts.Token;
                return true;
            }
        }

        public void BindClient(IPEndPoint rawEndPoint, IPEndPoint normalizedEndPoint)
        {
            RawBoundEndPoint = rawEndPoint;
            NormalizedBoundEndPoint = normalizedEndPoint;
        }

        public void Touch() => LastActiveTick = Environment.TickCount64;

        public UdpFlowGate GetOrCreateGate(UdpFlowKey key) => _gates.GetOrAdd(key, static _ => new UdpFlowGate());
        public bool TryGetGate(UdpFlowKey key, out UdpFlowGate? gate) => _gates.TryGetValue(key, out gate);

        public void TryCleanupIdleGate(UdpFlowKey key)
        {
            if (_gates.TryGetValue(key, out UdpFlowGate? gate)
                && gate.Lock.CurrentCount == 1
                && !Flows.ContainsKey(key))
            {
                _gates.TryRemove(new KeyValuePair<UdpFlowKey, UdpFlowGate>(key, gate));
            }
        }

        public bool TryRegisterFlow(UdpFlowKey key, UdpOutboundFlow newFlow, out UdpOutboundFlow? replaced)
        {
            lock (_stateLock)
            {
                if (_disposed != 0)
                {
                    replaced = null;
                    return false;
                }

                Flows.TryGetValue(key, out replaced);
                Flows[key] = newFlow;
                return true;
            }
        }

        public bool RemoveFlowIfSame(UdpFlowKey key, UdpOutboundFlow expected)
        {
            return Flows.TryRemove(new KeyValuePair<UdpFlowKey, UdpOutboundFlow>(key, expected));
        }

        public QuicPendingBuffer? GetOrCreateQuicBuffer(
            string dcidHex,
            Socks5Address dstAddr,
            int maxPending,
            Func<CancellationToken, Task> timeoutCallback)
        {
            if (_quicPending.TryGetValue(dcidHex, out QuicPendingBuffer? existing))
            {
                return existing;
            }

            if (_quicPending.Count >= maxPending)
            {
                return null;
            }

            lock (_stateLock)
            {
                if (_disposed != 0)
                {
                    return null;
                }

                return _quicPending.GetOrAdd(dcidHex, _key =>
                {
                    var timerCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
                    var buf = new QuicPendingBuffer(dstAddr, timerCts);
                    _ = timeoutCallback(timerCts.Token);
                    return buf;
                });
            }
        }

        public bool TryRemoveQuicBuffer(string dcidHex, out QuicPendingBuffer? buffer)
        {
            return _quicPending.TryRemove(dcidHex, out buffer);
        }

        public void Dispose()
        {
            lock (_stateLock)
            {
                if (_disposed != 0)
                {
                    return;
                }
                _disposed = 1;
            }

            _cts.Cancel();

            foreach (UdpOutboundFlow flow in Flows.Values)
            {
                flow.Dispose();
            }
            Flows.Clear();

            foreach (QuicPendingBuffer pending in _quicPending.Values)
            {
                pending.Dispose();
            }
            _quicPending.Clear();
            _gates.Clear();

            _cts.Dispose();
        }
    }

    private sealed class UdpOutboundFlow : IDisposable
    {
        private readonly UdpSession _session;
        private readonly UdpFlowKey _flowKey;
        private readonly byte[] _socksHeaderPrefix;
        private readonly Socket _outboundSocket;
        private readonly Socket _serverUdpSocket;
        private readonly IPEndPoint _targetEndPoint;
        private readonly IPAddress _expectedRemoteIp;
        private readonly ServerLogger _logger;
        private readonly CancellationTokenSource _cts;
        private readonly CancellationToken _token;
        private int _disposed;

        public long LastActiveTick { get; private set; }

        public UdpOutboundFlow(
            UdpSession session,
            UdpFlowKey flowKey,
            Socks5Address originalDstAddr,
            IPEndPoint targetEndPoint,
            Socket serverUdpSocket,
            ServerLogger logger)
        {
            _session = session;
            _flowKey = flowKey;
            _targetEndPoint = targetEndPoint;
            _expectedRemoteIp = Socks5Constants.NormalizeAddress(targetEndPoint.Address);
            _serverUdpSocket = serverUdpSocket;
            _logger = logger;

            _cts = session.TryGetCancellationToken(out CancellationToken sessionToken)
                ? CancellationTokenSource.CreateLinkedTokenSource(sessionToken)
                : new CancellationTokenSource();
            if (!session.TryGetCancellationToken(out _))
            {
                _cts.Cancel();
            }
            _token = _cts.Token;

            // 预构造 SOCKS5 UDP 响应头 (RSV=0, FRAG=0, 原样 DST.ADDR + DST.PORT)
            _socksHeaderPrefix = new byte[3 + originalDstAddr.GetEncodedLength()];
            originalDstAddr.WriteTo(_socksHeaderPrefix.AsSpan(3));

            Socket? sock = null;
            try
            {
                sock = new Socket(targetEndPoint.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                Socks5Constants.DisableUdpConnReset(sock);
                sock.Bind(new IPEndPoint(
                    targetEndPoint.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any,
                    0));
                _outboundSocket = sock;
            }
            catch
            {
                sock?.Dispose();
                _cts.Dispose();
                throw;
            }
            LastActiveTick = Environment.TickCount64;
        }

        public void Touch() => LastActiveTick = Environment.TickCount64;

        public async ValueTask SendAsync(byte[] payload, CancellationToken ct)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            Touch();
            try
            {
                await _outboundSocket.SendToAsync(payload, SocketFlags.None, _targetEndPoint, ct).ConfigureAwait(false);
            }
            catch (ObjectDisposedException)
            {
                // 并发销毁时安全退出
            }
        }

        public void StartReceiveLoop()
        {
            _ = Task.Run(ReceiveAndRelayBackAsync);
        }

        private async Task ReceiveAndRelayBackAsync()
        {
            byte[] buffer = ArrayPool<byte>.Shared.Rent(MaxUdpPacketSize);
            EndPoint anyRemote = _targetEndPoint.AddressFamily == AddressFamily.InterNetworkV6
                ? new IPEndPoint(IPAddress.IPv6Any, 0)
                : new IPEndPoint(IPAddress.Any, 0);

            try
            {
                while (!_token.IsCancellationRequested && Volatile.Read(ref _disposed) == 0)
                {
                    try
                    {
                        SocketReceiveFromResult recv = await _outboundSocket
                            .ReceiveFromAsync(buffer.AsMemory(_socksHeaderPrefix.Length), SocketFlags.None, anyRemote, _token)
                            .ConfigureAwait(false);

                        if (recv.ReceivedBytes <= 0)
                        {
                            continue;
                        }

                        // 校验回包来源 IP（归一化）与端口，防止第三方主机往随机出站端口注入伪造数据包
                        if (recv.RemoteEndPoint is not IPEndPoint remoteEp
                            || remoteEp.Port != _targetEndPoint.Port
                            || !Socks5Constants.NormalizeAddress(remoteEp.Address).Equals(_expectedRemoteIp))
                        {
                            continue;
                        }

                        Touch();
                        _session.Touch();

                        IPEndPoint? clientEp = _session.RawBoundEndPoint;
                        if (clientEp is null)
                        {
                            continue;
                        }

                        _socksHeaderPrefix.CopyTo(buffer, 0);
                        int totalLen = _socksHeaderPrefix.Length + recv.ReceivedBytes;
                        await _serverUdpSocket.SendToAsync(
                            buffer.AsMemory(0, totalLen),
                            SocketFlags.None,
                            clientEp,
                            _token).ConfigureAwait(false);
                    }
                    catch (SocketException ex) when (IsTransientSocketError(ex.SocketErrorCode))
                    {
                        // 忽略瞬时网络错误（如单包过大或 ICMP 复位），保持流活跃
                        continue;
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // 会话关闭
            }
            catch (ObjectDisposedException)
            {
                // Socket 关闭
            }
            catch (SocketException)
            {
                // 致命 Socket 错误，退出并清理自身
            }
            catch (Exception ex)
            {
                _logger.Error($"udp reply user={_session.User.UserName} flow={_flowKey.TargetKey}:{_flowKey.Port}: {ex.Message}");
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
                _session.RemoveFlowIfSame(_flowKey, this);
                _session.TryCleanupIdleGate(_flowKey);
                Dispose();
            }
        }

        private static bool IsTransientSocketError(SocketError err) => err is
            SocketError.ConnectionReset or
            SocketError.MessageSize or
            SocketError.WouldBlock or
            SocketError.TimedOut or
            SocketError.TryAgain;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try { _cts.Cancel(); } catch { }
            _outboundSocket.Dispose();
            _cts.Dispose();
        }
    }
}
