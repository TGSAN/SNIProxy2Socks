using System.Net;
using System.Net.Sockets;

namespace SNIProxy2Socks.Socks5;

/// <summary>
/// RFC 8305 Happy Eyeballs v2 连接器（支持动态双栈 DNS 解析、50ms Resolution Delay 与错峰竞速建连）。
/// </summary>
public static class HappyEyeballsConnector
{
    public const int DefaultAttemptDelayMs = 250;
    public const int DefaultResolutionDelayMs = 50;
    public const int MaxCandidates = 16;

    private readonly record struct AttemptResult(bool Won, byte ErrorReply);

    private sealed class RaceState
    {
        public Socket? Winner;
    }

    /// <summary>
    /// 对输入地址归一化并去重后，按地址族交替排序（默认 IPv4 优先），最多保留 MaxCandidates 个候选。
    /// </summary>
    public static IPAddress[] InterleaveAddresses(IReadOnlyList<IPAddress> ips, bool preferIpv6 = false)
    {
        if (ips.Count == 0)
        {
            return Array.Empty<IPAddress>();
        }

        var v4List = new List<IPAddress>();
        var v6List = new List<IPAddress>();
        var seen = new HashSet<IPAddress>();

        for (int i = 0; i < ips.Count; i++)
        {
            IPAddress ip = Socks5Constants.NormalizeAddress(ips[i]);
            if (!seen.Add(ip))
            {
                continue;
            }

            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                v4List.Add(ip);
            }
            else if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                v6List.Add(ip);
            }
        }

        List<IPAddress> primary = preferIpv6 ? v6List : v4List;
        List<IPAddress> secondary = preferIpv6 ? v4List : v6List;
        int total = Math.Min(primary.Count + secondary.Count, MaxCandidates);
        if (total == 0)
        {
            return Array.Empty<IPAddress>();
        }

        var result = new IPAddress[total];
        int outIdx = 0;
        int pIdx = 0;
        int sIdx = 0;

        while (outIdx < total && (pIdx < primary.Count || sIdx < secondary.Count))
        {
            if (pIdx < primary.Count)
            {
                result[outIdx++] = primary[pIdx++];
            }

            if (outIdx < total && sIdx < secondary.Count)
            {
                result[outIdx++] = secondary[sIdx++];
            }
        }

        return result;
    }

    /// <summary>
    /// 使用已知的 IP 列表按 Happy Eyeballs 错峰竞速建连（适合 DNS 缓存命中或单 IP 快速路径）。
    /// </summary>
    public static async Task<(Socket? Socket, byte ErrorReply)> ConnectAsync(
        IReadOnlyList<IPAddress> ips,
        ushort port,
        int connectTimeoutMs,
        int attemptDelayMs,
        CancellationToken serverCt)
    {
        IPAddress[] candidates = InterleaveAddresses(ips);
        if (candidates.Length == 0)
        {
            return (null, Socks5Constants.ReplyHostUnreachable);
        }

        int effectiveTimeoutMs = Math.Max(100, connectTimeoutMs);
        if (candidates.Length == 1)
        {
            return await ConnectSingleAsync(candidates[0], port, effectiveTimeoutMs, serverCt)
                .ConfigureAwait(false);
        }

        int effectiveDelayMs = Math.Clamp(attemptDelayMs > 0 ? attemptDelayMs : DefaultAttemptDelayMs, 10, 5000);
        return await ConnectRaceAsync(candidates, port, effectiveTimeoutMs, effectiveDelayMs, serverCt)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// 基于系统 DNS 执行完整 RFC 8305 Happy Eyeballs v2（适用于 DoH/DoT/TCP 上游建连）。
    /// </summary>
    public static async Task<(Socket? Socket, byte ErrorReply)> ConnectHostAsync(
        string host,
        ushort port,
        int connectTimeoutMs,
        int attemptDelayMs,
        CancellationToken ct,
        int resolutionDelayMs = DefaultResolutionDelayMs,
        bool preferIpv6 = false)
    {
        if (IPAddress.TryParse(host, out IPAddress? literalIp))
        {
            return await ConnectAsync([literalIp], port, connectTimeoutMs, attemptDelayMs, ct)
                .ConfigureAwait(false);
        }

        var dnsCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<IPAddress[]> v4Task = ResolveHostFamilyAsync(host, AddressFamily.InterNetwork, dnsCts.Token);
        Task<IPAddress[]> v6Task = ResolveHostFamilyAsync(host, AddressFamily.InterNetworkV6, dnsCts.Token);

        try
        {
            (Socket? sock, byte reply, _) = await ConnectWithDnsAsync(
                v4Task,
                v6Task,
                port,
                connectTimeoutMs,
                attemptDelayMs,
                ct,
                resolutionDelayMs,
                preferIpv6).ConfigureAwait(false);
            return (sock, reply);
        }
        finally
        {
            try { dnsCts.Cancel(); } catch { }
            _ = CleanupDnsLookupAsync(v4Task, v6Task, dnsCts);
        }
    }

    /// <summary>
    /// 边接收异步双栈 DNS 结果、边按 RFC 8305 执行 50ms Resolution Delay 与动态交错竞速建连。
    /// </summary>
    public static async Task<(Socket? Socket, byte ErrorReply, bool ResolvedAnyAddress)> ConnectWithDnsAsync(
        Task<IPAddress[]> ipv4Task,
        Task<IPAddress[]> ipv6Task,
        ushort port,
        int connectTimeoutMs,
        int attemptDelayMs,
        CancellationToken serverCt,
        int resolutionDelayMs = DefaultResolutionDelayMs,
        bool preferIpv6 = false)
    {
        int effectiveTimeoutMs = Math.Max(100, connectTimeoutMs);
        int effectiveDelayMs = Math.Clamp(attemptDelayMs > 0 ? attemptDelayMs : DefaultAttemptDelayMs, 10, 5000);
        int effectiveResolutionDelayMs = Math.Clamp(resolutionDelayMs, 0, 1000);

        Task<IPAddress[]> primaryTask = preferIpv6 ? ipv6Task : ipv4Task;
        Task<IPAddress[]> secondaryTask = preferIpv6 ? ipv4Task : ipv6Task;
        AddressFamily primaryFamily = preferIpv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork;

        var primaryQueue = new Queue<IPAddress>();
        var secondaryQueue = new Queue<IPAddress>();
        var seen = new HashSet<IPAddress>();
        int totalEnqueued = 0;

        bool primaryDone = false;
        bool secondaryDone = false;

        void EnqueueAddresses(IPAddress[] ips)
        {
            for (int i = 0; i < ips.Length && totalEnqueued < MaxCandidates; i++)
            {
                IPAddress ip = Socks5Constants.NormalizeAddress(ips[i]);
                if (!seen.Add(ip))
                {
                    continue;
                }

                if (ip.AddressFamily == primaryFamily)
                {
                    primaryQueue.Enqueue(ip);
                    totalEnqueued++;
                }
                else if (ip.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                {
                    secondaryQueue.Enqueue(ip);
                    totalEnqueued++;
                }
            }
        }

        void HarvestCompletedDns()
        {
            if (!primaryDone && primaryTask.IsCompleted)
            {
                primaryDone = true;
                EnqueueAddresses(SafeExtractIps(primaryTask));
            }
            if (!secondaryDone && secondaryTask.IsCompleted)
            {
                secondaryDone = true;
                EnqueueAddresses(SafeExtractIps(secondaryTask));
            }
        }

        var totalCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
        totalCts.CancelAfter(effectiveTimeoutMs);
        var raceCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);

        // 阶段 1：RFC 8305 §3 Resolution Delay
        try
        {
            HarvestCompletedDns();

            if (!primaryDone || !secondaryDone)
            {
                // 如果主族已经有地址则无需等待；否则等待第一批有效地址
                if (primaryQueue.Count == 0 && (!primaryDone || !secondaryDone))
                {
                    if (secondaryQueue.Count > 0 && !primaryDone)
                    {
                        // 仅次优族已有地址，执行 50ms Resolution Delay 等待主族
                        if (effectiveResolutionDelayMs > 0)
                        {
                            using var resDelayCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
                            await Task.WhenAny(primaryTask, Task.Delay(effectiveResolutionDelayMs, resDelayCts.Token))
                                .ConfigureAwait(false);
                            try { resDelayCts.Cancel(); } catch { }
                            HarvestCompletedDns();
                        }
                    }
                    else if (!primaryDone && !secondaryDone)
                    {
                        Task<Task<IPAddress[]>> anyDns = Task.WhenAny(primaryTask, secondaryTask);
                        await anyDns.WaitAsync(totalCts.Token).ConfigureAwait(false);
                        HarvestCompletedDns();

                        if (primaryQueue.Count == 0)
                        {
                            if (secondaryQueue.Count > 0 && !primaryDone)
                            {
                                if (effectiveResolutionDelayMs > 0)
                                {
                                    using var resDelayCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
                                    await Task.WhenAny(primaryTask, Task.Delay(effectiveResolutionDelayMs, resDelayCts.Token))
                                        .ConfigureAwait(false);
                                    try { resDelayCts.Cancel(); } catch { }
                                    HarvestCompletedDns();
                                }
                            }
                            else if (!primaryDone)
                            {
                                await primaryTask.WaitAsync(totalCts.Token).ConfigureAwait(false);
                                HarvestCompletedDns();
                            }
                            else if (!secondaryDone)
                            {
                                await secondaryTask.WaitAsync(totalCts.Token).ConfigureAwait(false);
                                HarvestCompletedDns();
                            }
                        }
                    }
                    else
                    {
                        // 其中一族已结束但队列仍为空，等待另一族
                        Task remainingTask = !primaryDone ? primaryTask : secondaryTask;
                        await remainingTask.WaitAsync(totalCts.Token).ConfigureAwait(false);
                        HarvestCompletedDns();
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            HarvestCompletedDns();
            if (primaryQueue.Count == 0 && secondaryQueue.Count == 0)
            {
                raceCts.Dispose();
                totalCts.Dispose();
                serverCt.ThrowIfCancellationRequested();
                return (null, Socks5Constants.ReplyHostUnreachable, false);
            }
        }

        if (primaryQueue.Count == 0 && secondaryQueue.Count == 0 && primaryDone && secondaryDone)
        {
            raceCts.Dispose();
            totalCts.Dispose();
            return (null, Socks5Constants.ReplyHostUnreachable, false);
        }

        // 阶段 2：RFC 8305 §4 + §5 动态交错与错峰竞速
        var state = new RaceState();
        var allStarted = new List<Task<AttemptResult>>(4);
        var inFlight = new List<Task<AttemptResult>>(4);
        bool nextPreferPrimary = true;
        long lastAttemptStartedTick = 0;
        byte lastReply = Socks5Constants.ReplyHostUnreachable;

        bool HasQueued() => primaryQueue.Count > 0 || secondaryQueue.Count > 0;

        bool TryDequeueNext(out IPAddress ip)
        {
            if (nextPreferPrimary)
            {
                if (primaryQueue.TryDequeue(out ip!))
                {
                    nextPreferPrimary = false;
                    return true;
                }
                if (secondaryQueue.TryDequeue(out ip!))
                {
                    nextPreferPrimary = true;
                    return true;
                }
            }
            else
            {
                if (secondaryQueue.TryDequeue(out ip!))
                {
                    nextPreferPrimary = true;
                    return true;
                }
                if (primaryQueue.TryDequeue(out ip!))
                {
                    nextPreferPrimary = false;
                    return true;
                }
            }

            ip = IPAddress.None;
            return false;
        }

        bool TryStartNextAttempt()
        {
            if (!TryDequeueNext(out IPAddress nextIp))
            {
                return false;
            }

            Task<AttemptResult> task = TryConnectCandidateAsync(nextIp, port, state, raceCts);
            allStarted.Add(task);
            inFlight.Add(task);
            lastAttemptStartedTick = Environment.TickCount64;
            return true;
        }

        Task? GetPendingDnsWaitTask()
        {
            if (!primaryDone && !secondaryDone)
            {
                return Task.WhenAny(primaryTask, secondaryTask);
            }
            if (!primaryDone)
            {
                return primaryTask;
            }
            if (!secondaryDone)
            {
                return secondaryTask;
            }
            return null;
        }

        try
        {
            while (Volatile.Read(ref state.Winner) is null && !raceCts.IsCancellationRequested)
            {
                HarvestCompletedDns();
                Task? pendingDnsWait = GetPendingDnsWaitTask();

                if (inFlight.Count == 0)
                {
                    if (HasQueued())
                    {
                        TryStartNextAttempt();
                        continue;
                    }

                    if (pendingDnsWait is not null)
                    {
                        try
                        {
                            await pendingDnsWait.WaitAsync(raceCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException)
                        {
                            break;
                        }
                        continue;
                    }

                    break;
                }

                bool hasQueued = HasQueued();
                if (!hasQueued && pendingDnsWait is null)
                {
                    Task<AttemptResult> finishedAttempt = await Task.WhenAny(inFlight).ConfigureAwait(false);
                    inFlight.Remove(finishedAttempt);

                    AttemptResult res = await finishedAttempt.ConfigureAwait(false);
                    if (res.Won)
                    {
                        break;
                    }
                    lastReply = res.ErrorReply;
                    continue;
                }

                if (hasQueued)
                {
                    long elapsed = Environment.TickCount64 - lastAttemptStartedTick;
                    int remainingDelayMs = Math.Max(0, effectiveDelayMs - (int)elapsed);
                    if (remainingDelayMs == 0)
                    {
                        TryStartNextAttempt();
                        continue;
                    }

                    using var stepCts = CancellationTokenSource.CreateLinkedTokenSource(raceCts.Token);
                    Task delayTask = Task.Delay(remainingDelayMs, stepCts.Token);
                    Task<Task<AttemptResult>> anyInFlightTask = Task.WhenAny(inFlight);

                    Task completed = pendingDnsWait is not null
                        ? await Task.WhenAny(anyInFlightTask, pendingDnsWait, delayTask).ConfigureAwait(false)
                        : await Task.WhenAny(anyInFlightTask, delayTask).ConfigureAwait(false);

                    try { stepCts.Cancel(); } catch { }

                    if (completed == anyInFlightTask)
                    {
                        Task<AttemptResult> finishedAttempt = await anyInFlightTask.ConfigureAwait(false);
                        inFlight.Remove(finishedAttempt);

                        AttemptResult res = await finishedAttempt.ConfigureAwait(false);
                        if (res.Won)
                        {
                            break;
                        }

                        lastReply = res.ErrorReply;
                        HarvestCompletedDns();
                        if (!raceCts.IsCancellationRequested && Volatile.Read(ref state.Winner) is null)
                        {
                            TryStartNextAttempt();
                        }
                    }
                    else if (pendingDnsWait is not null && completed == pendingDnsWait)
                    {
                        HarvestCompletedDns();
                    }
                    else
                    {
                        HarvestCompletedDns();
                        if (!raceCts.IsCancellationRequested && Volatile.Read(ref state.Winner) is null)
                        {
                            TryStartNextAttempt();
                        }
                    }
                }
                else
                {
                    // 队列暂时为空，但仍有后台 DNS 未完：同时等待在途连接与后台 DNS
                    Task<Task<AttemptResult>> anyInFlightTask = Task.WhenAny(inFlight);
                    Task completed = await Task.WhenAny(anyInFlightTask, pendingDnsWait!).ConfigureAwait(false);

                    if (completed == anyInFlightTask)
                    {
                        Task<AttemptResult> finishedAttempt = await anyInFlightTask.ConfigureAwait(false);
                        inFlight.Remove(finishedAttempt);

                        AttemptResult res = await finishedAttempt.ConfigureAwait(false);
                        if (res.Won)
                        {
                            break;
                        }
                        lastReply = res.ErrorReply;
                    }
                    else
                    {
                        HarvestCompletedDns();
                    }
                }
            }
        }
        catch
        {
            try { raceCts.Cancel(); } catch { }
            Socket? cleanupWinner = Interlocked.Exchange(ref state.Winner, null);
            cleanupWinner?.Dispose();
            _ = CleanupAfterWinAsync(allStarted, raceCts, totalCts);
            throw;
        }

        try { raceCts.Cancel(); } catch { }

        Socket? finalWinner = Volatile.Read(ref state.Winner);
        if (finalWinner is not null)
        {
            _ = CleanupAfterWinAsync(allStarted, raceCts, totalCts);
            return (finalWinner, Socks5Constants.ReplySucceeded, true);
        }

        try
        {
            if (allStarted.Count > 0)
            {
                await Task.WhenAll(allStarted).ConfigureAwait(false);
            }
        }
        finally
        {
            raceCts.Dispose();
            totalCts.Dispose();
        }

        serverCt.ThrowIfCancellationRequested();
        return (null, lastReply, totalEnqueued > 0);
    }

    private static async Task<IPAddress[]> ResolveHostFamilyAsync(string host, AddressFamily family, CancellationToken ct)
    {
        try
        {
            return await System.Net.Dns.GetHostAddressesAsync(host, family, ct).ConfigureAwait(false);
        }
        catch
        {
            return Array.Empty<IPAddress>();
        }
    }

    private static async Task CleanupDnsLookupAsync(
        Task<IPAddress[]> v4Task,
        Task<IPAddress[]> v6Task,
        CancellationTokenSource dnsCts)
    {
        try
        {
            await Task.WhenAll(v4Task, v6Task).ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            dnsCts.Dispose();
        }
    }

    private static IPAddress[] SafeExtractIps(Task<IPAddress[]> task)
    {
        if (!task.IsCompletedSuccessfully)
        {
            return Array.Empty<IPAddress>();
        }

        return task.Result;
    }

    private static async Task<(Socket? Socket, byte ErrorReply)> ConnectSingleAsync(
        IPAddress ip,
        ushort port,
        int connectTimeoutMs,
        CancellationToken serverCt)
    {
        var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        try
        {
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
            timeoutCts.CancelAfter(connectTimeoutMs);
            await socket.ConnectAsync(new IPEndPoint(ip, port), timeoutCts.Token).ConfigureAwait(false);
            Socks5Constants.EnableTcpKeepAlive(socket);
            return (socket, Socks5Constants.ReplySucceeded);
        }
        catch (SocketException ex)
        {
            socket.Dispose();
            return (null, MapSocketError(ex.SocketErrorCode));
        }
        catch
        {
            socket.Dispose();
            serverCt.ThrowIfCancellationRequested();
            return (null, Socks5Constants.ReplyHostUnreachable);
        }
    }

    private static async Task<(Socket? Socket, byte ErrorReply)> ConnectRaceAsync(
        IPAddress[] candidates,
        ushort port,
        int connectTimeoutMs,
        int attemptDelayMs,
        CancellationToken serverCt)
    {
        var totalCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
        totalCts.CancelAfter(connectTimeoutMs);
        var raceCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);

        var state = new RaceState();
        var allStarted = new List<Task<AttemptResult>>(candidates.Length);
        var inFlight = new List<Task<AttemptResult>>(candidates.Length);
        int nextIndex = 0;
        byte lastReply = Socks5Constants.ReplyHostUnreachable;

        void StartNext()
        {
            IPAddress ip = candidates[nextIndex++];
            Task<AttemptResult> task = TryConnectCandidateAsync(ip, port, state, raceCts);
            allStarted.Add(task);
            inFlight.Add(task);
        }

        try
        {
            StartNext();

            while (inFlight.Count > 0)
            {
                if (Volatile.Read(ref state.Winner) is not null)
                {
                    break;
                }

                if (nextIndex < candidates.Length)
                {
                    using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(raceCts.Token);
                    Task delayTask = Task.Delay(attemptDelayMs, delayCts.Token);
                    Task<Task<AttemptResult>> anyInFlightTask = Task.WhenAny(inFlight);

                    Task completed = await Task.WhenAny(anyInFlightTask, delayTask).ConfigureAwait(false);
                    if (completed == anyInFlightTask)
                    {
                        try { delayCts.Cancel(); } catch { }
                        Task<AttemptResult> finishedAttempt = await anyInFlightTask.ConfigureAwait(false);
                        inFlight.Remove(finishedAttempt);

                        AttemptResult res = await finishedAttempt.ConfigureAwait(false);
                        if (res.Won)
                        {
                            break;
                        }

                        lastReply = res.ErrorReply;
                        // RFC 8305: 前一个尝试快速失败时，不等待剩余延迟，立即启动下一个候选
                        if (nextIndex < candidates.Length
                            && !raceCts.IsCancellationRequested
                            && Volatile.Read(ref state.Winner) is null)
                        {
                            StartNext();
                        }
                    }
                    else
                    {
                        if (Volatile.Read(ref state.Winner) is not null || raceCts.IsCancellationRequested)
                        {
                            break;
                        }

                        if (nextIndex < candidates.Length)
                        {
                            StartNext();
                        }
                    }
                }
                else
                {
                    Task<AttemptResult> finishedAttempt = await Task.WhenAny(inFlight).ConfigureAwait(false);
                    inFlight.Remove(finishedAttempt);

                    AttemptResult res = await finishedAttempt.ConfigureAwait(false);
                    if (res.Won)
                    {
                        break;
                    }

                    lastReply = res.ErrorReply;
                }
            }
        }
        catch
        {
            try { raceCts.Cancel(); } catch { }
            Socket? cleanupWinner = Interlocked.Exchange(ref state.Winner, null);
            cleanupWinner?.Dispose();
            _ = CleanupAfterWinAsync(allStarted, raceCts, totalCts);
            throw;
        }

        try { raceCts.Cancel(); } catch { }

        Socket? finalWinner = Volatile.Read(ref state.Winner);
        if (finalWinner is not null)
        {
            // 败者任务的异步收尾放在后台，保证胜出连接 0 延迟返回，同时避免提前释放 CTS
            _ = CleanupAfterWinAsync(allStarted, raceCts, totalCts);
            return (finalWinner, Socks5Constants.ReplySucceeded);
        }

        try
        {
            await Task.WhenAll(allStarted).ConfigureAwait(false);
        }
        finally
        {
            raceCts.Dispose();
            totalCts.Dispose();
        }

        serverCt.ThrowIfCancellationRequested();
        return (null, lastReply);
    }

    private static async Task<AttemptResult> TryConnectCandidateAsync(
        IPAddress ip,
        ushort port,
        RaceState state,
        CancellationTokenSource raceCts)
    {
        var socket = new Socket(ip.AddressFamily, SocketType.Stream, ProtocolType.Tcp)
        {
            NoDelay = true
        };

        bool won = false;
        try
        {
            await socket.ConnectAsync(new IPEndPoint(ip, port), raceCts.Token).ConfigureAwait(false);
            if (Interlocked.CompareExchange(ref state.Winner, socket, null) is null)
            {
                won = true;
                Socks5Constants.EnableTcpKeepAlive(socket);
                try { raceCts.Cancel(); } catch { }
                return new AttemptResult(true, Socks5Constants.ReplySucceeded);
            }

            return new AttemptResult(false, Socks5Constants.ReplySucceeded);
        }
        catch (SocketException ex)
        {
            return new AttemptResult(false, MapSocketError(ex.SocketErrorCode));
        }
        catch
        {
            return new AttemptResult(false, Socks5Constants.ReplyHostUnreachable);
        }
        finally
        {
            if (!won)
            {
                socket.Dispose();
            }
        }
    }

    private static async Task CleanupAfterWinAsync(
        List<Task<AttemptResult>> allStarted,
        CancellationTokenSource raceCts,
        CancellationTokenSource totalCts)
    {
        try
        {
            await Task.WhenAll(allStarted).ConfigureAwait(false);
        }
        catch
        {
            // 败者任务异常已在内层吸收，此处兜底防止 UnobservedTaskException
        }
        finally
        {
            raceCts.Dispose();
            totalCts.Dispose();
        }
    }

    internal static SocketError MapReplyToSocketError(byte reply) => reply switch
    {
        Socks5Constants.ReplyConnectionRefused => SocketError.ConnectionRefused,
        Socks5Constants.ReplyNetworkUnreachable => SocketError.NetworkUnreachable,
        _ => SocketError.HostUnreachable
    };

    private static byte MapSocketError(SocketError errorCode) => errorCode switch
    {
        SocketError.ConnectionRefused => Socks5Constants.ReplyConnectionRefused,
        SocketError.NetworkUnreachable => Socks5Constants.ReplyNetworkUnreachable,
        _ => Socks5Constants.ReplyHostUnreachable
    };
}
