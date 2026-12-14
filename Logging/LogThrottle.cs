namespace SNIProxy2Socks.Logging;

/// <summary>
/// 无锁日志限流器，在指定时间窗口内抑制重复刷屏并统计被抑制条数。
/// </summary>
internal sealed class LogThrottle(TimeSpan interval, Func<long>? clockMs = null)
{
    private readonly long _intervalMs = Math.Max(1L, (long)interval.TotalMilliseconds);
    private readonly Func<long> _clockMs = clockMs ?? (() => Environment.TickCount64);
    private long _lastEmitMs = long.MinValue;
    private long _suppressed;

    public bool TryAcquire(out long suppressed)
    {
        long now = _clockMs();
        long prev = Volatile.Read(ref _lastEmitMs);

        if (prev != long.MinValue && (now - prev) < _intervalMs)
        {
            Interlocked.Increment(ref _suppressed);
            suppressed = 0;
            return false;
        }

        if (Interlocked.CompareExchange(ref _lastEmitMs, now, prev) == prev)
        {
            suppressed = Interlocked.Exchange(ref _suppressed, 0);
            return true;
        }

        Interlocked.Increment(ref _suppressed);
        suppressed = 0;
        return false;
    }
}
