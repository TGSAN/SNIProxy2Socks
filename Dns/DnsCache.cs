using System.Net;

namespace SNIProxy2Socks.Dns;

public enum DnsCacheKind : byte
{
    ResolvedIps = 0,
    RawWire = 1
}

/// <summary>
/// 多用户隔离的 DNS 缓存键（用户名 + 规范化域名 + 缓存类别/记录类型）。
/// </summary>
public readonly record struct DnsCacheKey(
    string UserName,
    string Domain,
    DnsCacheKind Kind = DnsCacheKind.ResolvedIps,
    ushort QueryType = 0);

internal sealed class DnsCacheEntry
{
    public required DnsCacheKey Key { get; init; }
    public IPAddress[]? Addresses { get; init; }
    public byte[]? RawResponse { get; init; }
    public required long ExpiresAtTimestamp { get; init; }
}

/// <summary>
/// 基于 TTL 过期与 FIFO（最老记录淘汰）上限控制的线程安全 DNS 缓存。
/// </summary>
public sealed class DnsCache
{
    private readonly int _maxSize;
    private readonly TimeProvider _timeProvider;
    private readonly Lock _lock = new();
    private readonly Dictionary<DnsCacheKey, LinkedListNode<DnsCacheEntry>> _map = new();
    private readonly LinkedList<DnsCacheEntry> _insertionOrder = new();

    public DnsCache(int maxSize, TimeProvider? timeProvider = null)
    {
        _maxSize = Math.Max(0, maxSize);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public int MaxSize => _maxSize;

    public int Count
    {
        get
        {
            lock (_lock)
            {
                return _map.Count;
            }
        }
    }

    public bool TryGet(string userName, string domain, out IPAddress[] addresses)
    {
        var key = new DnsCacheKey(userName, domain.ToLowerInvariant(), DnsCacheKind.ResolvedIps, 0);
        if (TryGetEntry(key, out DnsCacheEntry? entry) && entry?.Addresses is { Length: > 0 } cached)
        {
            addresses = cached;
            return true;
        }

        addresses = Array.Empty<IPAddress>();
        return false;
    }

    public void Set(string userName, string domain, IPAddress[] addresses, uint ttlSeconds)
    {
        var key = new DnsCacheKey(userName, domain.ToLowerInvariant(), DnsCacheKind.ResolvedIps, 0);
        if (ttlSeconds == 0 || addresses.Length == 0)
        {
            RemoveKey(key);
            return;
        }

        SetEntry(key, addresses, null, ttlSeconds);
    }

    public bool TryGetRaw(string userName, string domain, ushort qtype, out byte[] rawResponse)
    {
        var key = new DnsCacheKey(userName, domain.ToLowerInvariant(), DnsCacheKind.RawWire, qtype);
        if (TryGetEntry(key, out DnsCacheEntry? entry) && entry?.RawResponse is { Length: >= 12 } cached)
        {
            rawResponse = cached;
            return true;
        }

        rawResponse = Array.Empty<byte>();
        return false;
    }

    public void SetRaw(string userName, string domain, ushort qtype, byte[] rawResponse, uint ttlSeconds)
    {
        var key = new DnsCacheKey(userName, domain.ToLowerInvariant(), DnsCacheKind.RawWire, qtype);
        if (ttlSeconds == 0 || rawResponse.Length < 12)
        {
            RemoveKey(key);
            return;
        }

        SetEntry(key, null, rawResponse, ttlSeconds);
    }

    private bool TryGetEntry(DnsCacheKey key, out DnsCacheEntry? entry)
    {
        entry = null;
        if (_maxSize <= 0)
        {
            return false;
        }

        long now = _timeProvider.GetTimestamp();
        lock (_lock)
        {
            if (!_map.TryGetValue(key, out LinkedListNode<DnsCacheEntry>? node))
            {
                return false;
            }

            if (now >= node.Value.ExpiresAtTimestamp)
            {
                _insertionOrder.Remove(node);
                _map.Remove(key);
                return false;
            }

            entry = node.Value;
            return true;
        }
    }

    private void RemoveKey(DnsCacheKey key)
    {
        if (_maxSize <= 0)
        {
            return;
        }

        lock (_lock)
        {
            if (_map.Remove(key, out LinkedListNode<DnsCacheEntry>? existing))
            {
                _insertionOrder.Remove(existing);
            }
        }
    }

    private void SetEntry(DnsCacheKey key, IPAddress[]? addresses, byte[]? rawResponse, uint ttlSeconds)
    {
        if (_maxSize <= 0)
        {
            return;
        }

        long now = _timeProvider.GetTimestamp();
        uint clampedTtl = Math.Min(ttlSeconds, (uint)int.MaxValue);
        long expiresAt = now + (long)clampedTtl * _timeProvider.TimestampFrequency;
        var entry = new DnsCacheEntry
        {
            Key = key,
            Addresses = addresses,
            RawResponse = rawResponse,
            ExpiresAtTimestamp = expiresAt
        };

        lock (_lock)
        {
            if (_map.Remove(key, out LinkedListNode<DnsCacheEntry>? existing))
            {
                _insertionOrder.Remove(existing);
            }

            while (_map.Count >= _maxSize && _insertionOrder.First is not null)
            {
                LinkedListNode<DnsCacheEntry> oldest = _insertionOrder.First;
                _insertionOrder.RemoveFirst();
                _map.Remove(oldest.Value.Key);
            }

            LinkedListNode<DnsCacheEntry> node = _insertionOrder.AddLast(entry);
            _map[key] = node;
        }
    }
}
