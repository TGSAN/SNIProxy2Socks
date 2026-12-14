using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Sniffer;
using SNIProxy2Socks.Socks5;

namespace SNIProxy2Socks.Dns;

/// <summary>
/// 渐进式双栈 DNS 解析句柄：允许调用方按 IPv4 / IPv6 各自到达时机立刻开展 Happy Eyeballs 竞速建连。
/// </summary>
public sealed class DnsResolutionHandle
{
    public static readonly DnsResolutionHandle Empty = new(
        isCached: true,
        cachedAddresses: Array.Empty<IPAddress>(),
        ipv4Task: Task.FromResult(Array.Empty<IPAddress>()),
        ipv6Task: Task.FromResult(Array.Empty<IPAddress>()));

    private DnsResolutionHandle(
        bool isCached,
        IPAddress[]? cachedAddresses,
        Task<IPAddress[]> ipv4Task,
        Task<IPAddress[]> ipv6Task)
    {
        IsCached = isCached;
        CachedAddresses = cachedAddresses;
        IPv4Task = ipv4Task;
        IPv6Task = ipv6Task;
    }

    public bool IsCached { get; }
    public IPAddress[]? CachedAddresses { get; }
    public Task<IPAddress[]> IPv4Task { get; }
    public Task<IPAddress[]> IPv6Task { get; }

    internal static DnsResolutionHandle FromCached(IPAddress[] cached) =>
        new(
            isCached: true,
            cachedAddresses: cached,
            ipv4Task: Task.FromResult(Array.Empty<IPAddress>()),
            ipv6Task: Task.FromResult(Array.Empty<IPAddress>()));

    internal static DnsResolutionHandle FromPending(Task<IPAddress[]> ipv4Task, Task<IPAddress[]> ipv6Task) =>
        new(
            isCached: false,
            cachedAddresses: null,
            ipv4Task: ipv4Task,
            ipv6Task: ipv6Task);
}

/// <summary>
/// 单用户 DNS 解析器：封装缓存查询、Singleflight 去重、独立双栈渐进竞速及可选不写缓存的系统 DNS 回退。
/// </summary>
public sealed class UserDnsResolver : IAsyncDisposable
{
    private const int SecondaryFamilyGraceCapMs = 1500;
    private const int SystemFallbackTimeoutCapMs = 3000;

    private readonly string _userName;
    private readonly DnsCache _cache;
    private readonly int _timeoutMs;
    private readonly IReadOnlyList<IDnsUpstream> _upstreams;
    private readonly bool _fallbackToSystemDns;
    private readonly Func<string, AddressFamily, CancellationToken, Task<IPAddress[]>> _systemDnsLookup;
    private readonly Action<string>? _debugLog;
    private readonly ConcurrentDictionary<string, Lazy<DnsResolutionOperation>> _inflight = new(StringComparer.Ordinal);
    private int _nextTxId;

    private sealed class DnsResolutionOperation
    {
        public TaskCompletionSource<IPAddress[]> IPv4Tcs { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<IPAddress[]> IPv6Tcs { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<IPAddress[]> CombinedTcs { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
    }

    public UserDnsResolver(
        string userName,
        IReadOnlyList<DnsUpstreamEndpoint> endpoints,
        DnsCache cache,
        int timeoutMs,
        RemoteCertificateValidationCallback? testCertCallback = null,
        int happyEyeballsDelayMs = HappyEyeballsConnector.DefaultAttemptDelayMs,
        int connectTimeoutMs = 10000,
        bool fallbackToSystemDns = false,
        Func<string, AddressFamily, CancellationToken, Task<IPAddress[]>>? systemDnsLookup = null,
        Action<string>? debugLog = null)
    {
        _userName = userName;
        _cache = cache;
        _timeoutMs = Math.Max(500, timeoutMs);
        _fallbackToSystemDns = fallbackToSystemDns;
        _systemDnsLookup = systemDnsLookup ?? DefaultSystemDnsLookupAsync;
        _debugLog = debugLog;

        var list = new List<IDnsUpstream>(endpoints.Count);
        foreach (DnsUpstreamEndpoint ep in endpoints)
        {
            list.Add(DnsUpstreamFactory.Create(ep, testCertCallback, happyEyeballsDelayMs, connectTimeoutMs));
        }
        _upstreams = list;
    }

    public int UpstreamCount => _upstreams.Count;

    /// <summary>
    /// 启动或复用 Singleflight 双栈解析句柄，供 Happy Eyeballs v2 边解析边建连使用。
    /// </summary>
    public DnsResolutionHandle StartResolve(string domain)
    {
        if (!DomainValidator.TryNormalizeDomain(domain, out string normalized))
        {
            return DnsResolutionHandle.Empty;
        }

        if (_cache.TryGet(_userName, normalized, out IPAddress[] cached))
        {
            return DnsResolutionHandle.FromCached(cached);
        }

        if (_upstreams.Count == 0 && !_fallbackToSystemDns)
        {
            return DnsResolutionHandle.Empty;
        }

        DnsResolutionOperation op = GetOrStartOperation(normalized);
        return DnsResolutionHandle.FromPending(op.IPv4Tcs.Task, op.IPv6Tcs.Task);
    }

    public async Task<IPAddress[]> ResolveAsync(string domain, CancellationToken ct)
    {
        if (!DomainValidator.TryNormalizeDomain(domain, out string normalized))
        {
            return Array.Empty<IPAddress>();
        }

        if (_cache.TryGet(_userName, normalized, out IPAddress[] cached))
        {
            return cached;
        }

        if (_upstreams.Count == 0 && !_fallbackToSystemDns)
        {
            return Array.Empty<IPAddress>();
        }

        DnsResolutionOperation op = GetOrStartOperation(normalized);
        Task<IPAddress[]> v4Task = op.IPv4Tcs.Task;
        Task<IPAddress[]> v6Task = op.IPv6Tcs.Task;

        if (op.CombinedTcs.Task.IsCompleted)
        {
            return await op.CombinedTcs.Task.ConfigureAwait(false);
        }

        Task first = await Task.WhenAny(v4Task, v6Task).WaitAsync(ct).ConfigureAwait(false);
        if (first == v4Task)
        {
            IPAddress[] v4Ips = await v4Task.ConfigureAwait(false);
            if (v4Ips.Length > 0)
            {
                if (!v6Task.IsCompleted)
                {
                    await Task.WhenAny(v6Task, Task.Delay(100, ct)).ConfigureAwait(false);
                    ct.ThrowIfCancellationRequested();
                }

                IPAddress[] v6Ips = v6Task.IsCompletedSuccessfully ? v6Task.Result : Array.Empty<IPAddress>();
                return MergeAddresses(v4Ips, v6Ips);
            }

            IPAddress[] onlyV6 = await v6Task.WaitAsync(ct).ConfigureAwait(false);
            return MergeAddresses(Array.Empty<IPAddress>(), onlyV6);
        }
        else
        {
            IPAddress[] v6Ips = await v6Task.ConfigureAwait(false);
            if (v6Ips.Length > 0)
            {
                if (!v4Task.IsCompleted)
                {
                    await Task.WhenAny(v4Task, Task.Delay(350, ct)).ConfigureAwait(false);
                    ct.ThrowIfCancellationRequested();
                }

                IPAddress[] v4Ips = v4Task.IsCompletedSuccessfully ? v4Task.Result : Array.Empty<IPAddress>();
                return MergeAddresses(v4Ips, v6Ips);
            }

            IPAddress[] onlyV4 = await v4Task.WaitAsync(ct).ConfigureAwait(false);
            return MergeAddresses(onlyV4, Array.Empty<IPAddress>());
        }
    }

    private DnsResolutionOperation GetOrStartOperation(string normalizedDomain)
    {
        Lazy<DnsResolutionOperation> lazy = _inflight.GetOrAdd(
            normalizedDomain,
            key => new Lazy<DnsResolutionOperation>(
                () =>
                {
                    var op = new DnsResolutionOperation();
                    _ = RunDualStackQueryAsync(key, op);
                    return op;
                },
                LazyThreadSafetyMode.ExecutionAndPublication));

        return lazy.Value;
    }

    private async Task RunDualStackQueryAsync(string domain, DnsResolutionOperation op)
    {
        CancellationTokenSource? totalCts = null;
        CancellationTokenSource? aCts = null;
        CancellationTokenSource? aaaaCts = null;
        CancellationTokenSource? fallbackCts = null;

        try
        {
            // 二次检查缓存，避免并发临界区重复打上游
            if (_cache.TryGet(_userName, domain, out IPAddress[] cached))
            {
                (IPAddress[] cachedV4, IPAddress[] cachedV6) = SplitByFamily(cached);
                op.IPv4Tcs.TrySetResult(cachedV4);
                op.IPv6Tcs.TrySetResult(cachedV6);
                op.CombinedTcs.TrySetResult(cached);
                return;
            }

            if (_upstreams.Count == 0)
            {
                if (_fallbackToSystemDns)
                {
                    fallbackCts = new CancellationTokenSource(Math.Min(_timeoutMs, SystemFallbackTimeoutCapMs));
                    await RunSystemFallbackAsync(domain, op, fallbackCts.Token).ConfigureAwait(false);
                }
                return;
            }

            totalCts = new CancellationTokenSource(_timeoutMs);
            aCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);
            aaaaCts = CancellationTokenSource.CreateLinkedTokenSource(totalCts.Token);

            Task<(IPAddress[] Ips, uint MinTtl)> v4Task = QueryFamilyAsync(domain, DnsRecordType.A, aCts);
            Task<(IPAddress[] Ips, uint MinTtl)> v6Task = QueryFamilyAsync(domain, DnsRecordType.AAAA, aaaaCts);

            Task<(IPAddress[] Ips, uint MinTtl)> firstDone = await Task.WhenAny(v4Task, v6Task).ConfigureAwait(false);
            bool v4First = firstDone == v4Task;

            IPAddress[] v4Ips;
            IPAddress[] v6Ips;
            uint v4Ttl;
            uint v6Ttl;
            int secondaryCapMs = Math.Min(_timeoutMs, SecondaryFamilyGraceCapMs);

            if (v4First)
            {
                (v4Ips, v4Ttl) = await v4Task.ConfigureAwait(false);
                if (v4Ips.Length > 0)
                {
                    // 首族成功：立即释放 Happy Eyeballs 起跑，另一族收尾后正常缓存
                    op.IPv4Tcs.TrySetResult(v4Ips);
                    if (!v6Task.IsCompleted)
                    {
                        try { aaaaCts.CancelAfter(secondaryCapMs); } catch { }
                    }
                    (v6Ips, v6Ttl) = await v6Task.ConfigureAwait(false);
                    op.IPv6Tcs.TrySetResult(v6Ips);
                }
                else
                {
                    if (!_fallbackToSystemDns)
                    {
                        op.IPv4Tcs.TrySetResult(v4Ips);
                    }
                    (v6Ips, v6Ttl) = await v6Task.ConfigureAwait(false);
                    if (v6Ips.Length > 0 || !_fallbackToSystemDns)
                    {
                        op.IPv4Tcs.TrySetResult(v4Ips);
                        op.IPv6Tcs.TrySetResult(v6Ips);
                    }
                }
            }
            else
            {
                (v6Ips, v6Ttl) = await v6Task.ConfigureAwait(false);
                if (v6Ips.Length > 0)
                {
                    op.IPv6Tcs.TrySetResult(v6Ips);
                    if (!v4Task.IsCompleted)
                    {
                        try { aCts.CancelAfter(secondaryCapMs); } catch { }
                    }
                    (v4Ips, v4Ttl) = await v4Task.ConfigureAwait(false);
                    op.IPv4Tcs.TrySetResult(v4Ips);
                }
                else
                {
                    if (!_fallbackToSystemDns)
                    {
                        op.IPv6Tcs.TrySetResult(v6Ips);
                    }
                    (v4Ips, v4Ttl) = await v4Task.ConfigureAwait(false);
                    if (v4Ips.Length > 0 || !_fallbackToSystemDns)
                    {
                        op.IPv4Tcs.TrySetResult(v4Ips);
                        op.IPv6Tcs.TrySetResult(v6Ips);
                    }
                }
            }

            if (v4Ips.Length == 0 && v6Ips.Length == 0 && _fallbackToSystemDns)
            {
                // 规则 DNS 双栈皆空时回退系统 DNS，结果绝不写入缓存
                fallbackCts = new CancellationTokenSource(Math.Min(_timeoutMs, SystemFallbackTimeoutCapMs));
                await RunSystemFallbackAsync(domain, op, fallbackCts.Token).ConfigureAwait(false);
                return;
            }

            IPAddress[] combined = MergeAddresses(v4Ips, v6Ips);
            uint minTtl = uint.MaxValue;
            if (v4Ips.Length > 0 && v4Ttl < minTtl) minTtl = v4Ttl;
            if (v6Ips.Length > 0 && v6Ttl < minTtl) minTtl = v6Ttl;

            if (combined.Length > 0 && minTtl > 0 && minTtl != uint.MaxValue)
            {
                _cache.Set(_userName, domain, combined, minTtl);
            }

            op.CombinedTcs.TrySetResult(combined);
        }
        catch
        {
            op.IPv4Tcs.TrySetResult(Array.Empty<IPAddress>());
            op.IPv6Tcs.TrySetResult(Array.Empty<IPAddress>());
            op.CombinedTcs.TrySetResult(Array.Empty<IPAddress>());
        }
        finally
        {
            op.IPv4Tcs.TrySetResult(Array.Empty<IPAddress>());
            op.IPv6Tcs.TrySetResult(Array.Empty<IPAddress>());
            op.CombinedTcs.TrySetResult(Array.Empty<IPAddress>());

            _inflight.TryRemove(domain, out _);
            fallbackCts?.Dispose();
            aaaaCts?.Dispose();
            aCts?.Dispose();
            totalCts?.Dispose();
        }
    }

    private async Task RunSystemFallbackAsync(string domain, DnsResolutionOperation op, CancellationToken ct)
    {
        Task<IPAddress[]> v4Task = SafeSystemLookupAsync(domain, AddressFamily.InterNetwork, ct);
        Task<IPAddress[]> v6Task = SafeSystemLookupAsync(domain, AddressFamily.InterNetworkV6, ct);

        Task<IPAddress[]> firstDone = await Task.WhenAny(v4Task, v6Task).ConfigureAwait(false);
        IPAddress[] v4Ips;
        IPAddress[] v6Ips;

        if (firstDone == v4Task)
        {
            v4Ips = await v4Task.ConfigureAwait(false);
            op.IPv4Tcs.TrySetResult(v4Ips);
            v6Ips = await v6Task.ConfigureAwait(false);
            op.IPv6Tcs.TrySetResult(v6Ips);
        }
        else
        {
            v6Ips = await v6Task.ConfigureAwait(false);
            op.IPv6Tcs.TrySetResult(v6Ips);
            v4Ips = await v4Task.ConfigureAwait(false);
            op.IPv4Tcs.TrySetResult(v4Ips);
        }

        IPAddress[] combined = MergeAddresses(v4Ips, v6Ips);
        op.CombinedTcs.TrySetResult(combined);
        _debugLog?.Invoke($"dns fallback user={_userName} domain={domain} ips={combined.Length}");
    }

    private async Task<IPAddress[]> SafeSystemLookupAsync(string domain, AddressFamily family, CancellationToken ct)
    {
        try
        {
            IPAddress[] raw = await _systemDnsLookup(domain, family, ct).ConfigureAwait(false);
            if (raw.Length == 0)
            {
                return Array.Empty<IPAddress>();
            }

            var filtered = new List<IPAddress>(raw.Length);
            foreach (IPAddress rawIp in raw)
            {
                IPAddress norm = Socks5Constants.NormalizeAddress(rawIp);
                if (norm.AddressFamily == family && !filtered.Contains(norm))
                {
                    filtered.Add(norm);
                }
            }
            return filtered.ToArray();
        }
        catch
        {
            return Array.Empty<IPAddress>();
        }
    }

    private static async Task<IPAddress[]> DefaultSystemDnsLookupAsync(
        string host,
        AddressFamily family,
        CancellationToken ct)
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

    private async Task<(IPAddress[] Ips, uint MinTtl)> QueryFamilyAsync(
        string domain,
        DnsRecordType recordType,
        CancellationTokenSource familyCts)
    {
        ushort txId = NextTxId();
        byte[] query = DnsMessage.BuildQuery(domain, recordType, txId);
        AddressFamily expectedFamily = recordType == DnsRecordType.A
            ? AddressFamily.InterNetwork
            : AddressFamily.InterNetworkV6;

        var pending = new List<Task<DnsParsedResponse>>(_upstreams.Count);
        foreach (IDnsUpstream upstream in _upstreams)
        {
            pending.Add(QuerySingleAsync(upstream, query, txId, familyCts.Token));
        }

        try
        {
            while (pending.Count > 0)
            {
                Task<DnsParsedResponse> finished = await Task.WhenAny(pending).ConfigureAwait(false);
                pending.Remove(finished);

                DnsParsedResponse resp = await finished.ConfigureAwait(false);
                if (!resp.Success || resp.Addresses.Count == 0)
                {
                    continue;
                }

                var filtered = new List<IPAddress>(resp.Addresses.Count);
                foreach (IPAddress rawIp in resp.Addresses)
                {
                    IPAddress norm = Socks5Constants.NormalizeAddress(rawIp);
                    if (norm.AddressFamily == expectedFamily && !filtered.Contains(norm))
                    {
                        filtered.Add(norm);
                    }
                }

                if (filtered.Count > 0)
                {
                    try { familyCts.Cancel(); } catch { }
                    return (filtered.ToArray(), resp.MinTtlSeconds);
                }
            }
        }
        finally
        {
            try { familyCts.Cancel(); } catch { }
        }

        return (Array.Empty<IPAddress>(), uint.MaxValue);
    }

    private static (IPAddress[] V4, IPAddress[] V6) SplitByFamily(IPAddress[] combined)
    {
        var v4 = new List<IPAddress>();
        var v6 = new List<IPAddress>();
        foreach (IPAddress raw in combined)
        {
            IPAddress norm = Socks5Constants.NormalizeAddress(raw);
            if (norm.AddressFamily == AddressFamily.InterNetwork)
            {
                if (!v4.Contains(norm)) v4.Add(norm);
            }
            else if (norm.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (!v6.Contains(norm)) v6.Add(norm);
            }
        }
        return (v4.ToArray(), v6.ToArray());
    }

    private static IPAddress[] MergeAddresses(IPAddress[] v4List, IPAddress[] v6List)
    {
        if (v4List.Length == 0 && v6List.Length == 0)
        {
            return Array.Empty<IPAddress>();
        }

        var list = new List<IPAddress>(v4List.Length + v6List.Length);
        foreach (IPAddress ip in v4List)
        {
            if (!list.Contains(ip)) list.Add(ip);
        }
        foreach (IPAddress ip in v6List)
        {
            if (!list.Contains(ip)) list.Add(ip);
        }
        return list.ToArray();
    }

    /// <summary>
    /// 转发原始 DNS 查询报文到当前用户规则的上游（供 dns_hijack 模式使用），保留原始 TXID 并复用缓存。
    /// </summary>
    public async Task<byte[]> ForwardRawQueryAsync(byte[] clientQueryWire, CancellationToken ct)
    {
        if (clientQueryWire.Length < 12)
        {
            return DnsMessage.BuildServFail(clientQueryWire);
        }

        ushort clientTxId = BinaryPrimitives.ReadUInt16BigEndian(clientQueryWire.AsSpan(0, 2));
        bool hasQuestion = DnsMessage.TryParseQueryQuestion(
            clientQueryWire,
            out _,
            out string qname,
            out ushort qtype,
            out ushort qclass);
        bool cacheableQuestion = hasQuestion && qclass == 1 && !string.IsNullOrEmpty(qname);

        if (cacheableQuestion && _cache.TryGetRaw(_userName, qname, qtype, out byte[] cached))
        {
            byte[] copy = new byte[cached.Length];
            cached.CopyTo(copy, 0);
            BinaryPrimitives.WriteUInt16BigEndian(copy.AsSpan(0, 2), clientTxId);
            return copy;
        }

        if (_upstreams.Count == 0)
        {
            return DnsMessage.BuildServFail(clientQueryWire);
        }

        ushort upstreamTxId = NextTxId();
        byte[] upstreamQuery = new byte[clientQueryWire.Length];
        clientQueryWire.CopyTo(upstreamQuery, 0);
        BinaryPrimitives.WriteUInt16BigEndian(upstreamQuery.AsSpan(0, 2), upstreamTxId);

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        linkedCts.CancelAfter(_timeoutMs);
        CancellationToken queryCt = linkedCts.Token;

        var pending = new List<Task<byte[]?>>(_upstreams.Count);
        foreach (IDnsUpstream upstream in _upstreams)
        {
            pending.Add(QueryRawSingleAsync(upstream, upstreamQuery, upstreamTxId, queryCt));
        }

        byte[]? bestResp = null;
        uint bestMinTtl = 0;
        byte bestRcode = 0;
        bool bestTruncated = false;
        byte[]? fallbackResp = null;

        try
        {
            while (pending.Count > 0)
            {
                Task<byte[]?> finished = await Task.WhenAny(pending).ConfigureAwait(false);
                pending.Remove(finished);

                byte[]? raw = await finished.ConfigureAwait(false);
                if (raw is null || !DnsMessage.TryExtractMinAnswerTtl(raw, out uint minTtl, out byte rcode, out bool truncated))
                {
                    continue;
                }

                // NOERROR (0) 或 NXDOMAIN (3) 视为确定性有效结果，立即采用并取消其余上游
                if (rcode is 0 or 3)
                {
                    bestResp = raw;
                    bestMinTtl = minTtl;
                    bestRcode = rcode;
                    bestTruncated = truncated;
                    break;
                }

                fallbackResp ??= raw;
            }
        }
        finally
        {
            linkedCts.Cancel();
        }

        byte[]? selected = bestResp ?? fallbackResp;
        if (selected is null)
        {
            return DnsMessage.BuildServFail(clientQueryWire);
        }

        if (bestResp is not null && cacheableQuestion && bestRcode == 0 && !bestTruncated && bestMinTtl > 0)
        {
            byte[] cacheCopy = new byte[selected.Length];
            selected.CopyTo(cacheCopy, 0);
            _cache.SetRaw(_userName, qname, qtype, cacheCopy, bestMinTtl);
        }

        BinaryPrimitives.WriteUInt16BigEndian(selected.AsSpan(0, 2), clientTxId);
        return selected;
    }

    private static async Task<byte[]?> QueryRawSingleAsync(
        IDnsUpstream upstream,
        byte[] queryWire,
        ushort txId,
        CancellationToken ct)
    {
        try
        {
            return await upstream.QueryRawAsync(queryWire, txId, ct).ConfigureAwait(false);
        }
        catch
        {
            return null;
        }
    }

    private static async Task<DnsParsedResponse> QuerySingleAsync(
        IDnsUpstream upstream,
        byte[] queryWire,
        ushort txId,
        CancellationToken ct)
    {
        try
        {
            return await upstream.QueryAsync(queryWire, txId, ct).ConfigureAwait(false);
        }
        catch
        {
            return new DnsParsedResponse(false, false, 0, Array.Empty<IPAddress>(), 0);
        }
    }

    private ushort NextTxId()
    {
        return (ushort)(Interlocked.Increment(ref _nextTxId) & 0xFFFF);
    }

    public async ValueTask DisposeAsync()
    {
        foreach (IDnsUpstream upstream in _upstreams)
        {
            await upstream.DisposeAsync().ConfigureAwait(false);
        }
    }
}
