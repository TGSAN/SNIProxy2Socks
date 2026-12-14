using System.Net;

namespace SNIProxy2Socks.Sniffer;

/// <summary>
/// 域名合法性校验与规范化工具。
/// </summary>
public static class DomainValidator
{
    /// <summary>
    /// 规范化并校验域名，过滤 IPv4/IPv6 字面量及非法主机名。
    /// </summary>
    public static bool TryNormalizeDomain(ReadOnlySpan<char> raw, out string domain)
    {
        domain = string.Empty;

        ReadOnlySpan<char> trimmed = raw.Trim();
        while (trimmed.Length > 0 && trimmed[^1] == '.')
        {
            trimmed = trimmed[..^1];
        }

        if (trimmed.IsEmpty || trimmed.Length > 253)
        {
            return false;
        }

        // 拒绝任何 IP 字面量（含方括号包围的 IPv6 或纯整数形式的 IPv4）
        if (trimmed[0] == '[' || trimmed[^1] == ']')
        {
            return false;
        }

        if (IPAddress.TryParse(trimmed, out _))
        {
            return false;
        }

        // 校验每一个 DNS 标签
        int labelStart = 0;
        for (int i = 0; i <= trimmed.Length; i++)
        {
            if (i == trimmed.Length || trimmed[i] == '.')
            {
                int labelLen = i - labelStart;
                if (labelLen < 1 || labelLen > 63)
                {
                    return false;
                }

                ReadOnlySpan<char> label = trimmed.Slice(labelStart, labelLen);
                if (label[0] == '-' || label[^1] == '-')
                {
                    return false;
                }

                for (int j = 0; j < label.Length; j++)
                {
                    char c = label[j];
                    bool valid = (c is >= 'a' and <= 'z')
                        || (c is >= 'A' and <= 'Z')
                        || (c is >= '0' and <= '9')
                        || c == '-'
                        || c == '_';
                    if (!valid)
                    {
                        return false;
                    }
                }

                labelStart = i + 1;
            }
        }

        domain = trimmed.ToString().ToLowerInvariant();
        return true;
    }
}
