namespace SNIProxy2Socks.Sniffer;

/// <summary>
/// 协议嗅探状态。
/// </summary>
public enum SniffStatus
{
    /// <summary>
    /// 成功嗅探并验证出有效域名。
    /// </summary>
    Matched,

    /// <summary>
    /// 确认不符合当前协议或不含有效域名。
    /// </summary>
    NotMatched,

    /// <summary>
    /// 可能是目标协议，但当前数据不足以完成解析。
    /// </summary>
    NeedMoreData
}

/// <summary>
/// 协议嗅探结果。
/// </summary>
public readonly record struct SniffResult(SniffStatus Status, string? Domain)
{
    public static SniffResult Match(string domain) => new(SniffStatus.Matched, domain);
    public static SniffResult NotMatch() => new(SniffStatus.NotMatched, null);
    public static SniffResult NeedMore() => new(SniffStatus.NeedMoreData, null);
}
