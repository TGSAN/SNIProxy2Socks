using System.Buffers;
using System.Text;

namespace SNIProxy2Socks.Sniffer;

/// <summary>
/// HTTP 明文流量域名嗅探器（参考 mihomo HTTP Sniffer）。
/// </summary>
public static class HttpSniffer
{
    private const int MaxHeaderScanBytes = 8192;

    private static readonly string[] Methods =
    [
        "GET ",
        "POST ",
        "HEAD ",
        "PUT ",
        "DELETE ",
        "OPTIONS ",
        "CONNECT ",
        "PATCH ",
        "TRACE "
    ];

    public static SniffResult Sniff(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return SniffResult.NeedMore();
        }

        // 检查是否为 HTTP 请求方法或方法前缀
        bool exactMethod = false;
        bool prefixMatch = false;

        foreach (string method in Methods)
        {
            if (data.Length >= method.Length)
            {
                if (IsAsciiPrefix(data, method))
                {
                    exactMethod = true;
                    break;
                }
            }
            else if (IsPrefixOfMethod(data, method))
            {
                prefixMatch = true;
            }
        }

        if (!exactMethod)
        {
            return prefixMatch ? SniffResult.NeedMore() : SniffResult.NotMatch();
        }

        int scanLen = Math.Min(data.Length, MaxHeaderScanBytes);
        ReadOnlySpan<byte> slice = data[..scanLen];
        string text = Encoding.ASCII.GetString(slice);

        int firstNewline = text.IndexOf('\n');
        if (firstNewline < 0)
        {
            return data.Length >= MaxHeaderScanBytes ? SniffResult.NotMatch() : SniffResult.NeedMore();
        }

        // 校验请求行基本合法性
        ReadOnlySpan<char> requestLine = text.AsSpan(0, firstNewline).TrimEnd('\r');
        if (!requestLine.Contains(' '))
        {
            return SniffResult.NotMatch();
        }

        int pos = firstNewline + 1;
        bool sawEmptyLine = false;

        while (pos < text.Length)
        {
            int nextNewline = text.IndexOf('\n', pos);
            if (nextNewline < 0)
            {
                // 最后一行尚未读完整
                break;
            }

            ReadOnlySpan<char> line = text.AsSpan(pos, nextNewline - pos).TrimEnd('\r');
            pos = nextNewline + 1;

            if (line.IsEmpty)
            {
                sawEmptyLine = true;
                break;
            }

            if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
            {
                ReadOnlySpan<char> rawHost = line[5..].Trim();
                return TryExtractHostDomain(rawHost, out string domain)
                    ? SniffResult.Match(domain)
                    : SniffResult.NotMatch();
            }
        }

        if (sawEmptyLine || data.Length >= MaxHeaderScanBytes)
        {
            return SniffResult.NotMatch();
        }

        return SniffResult.NeedMore();
    }

    private static bool TryExtractHostDomain(ReadOnlySpan<char> rawHost, out string domain)
    {
        domain = string.Empty;
        if (rawHost.IsEmpty)
        {
            return false;
        }

        // 拒绝带方括号的 IPv6 字面量（如 [::1]:8080）
        if (rawHost[0] == '[')
        {
            return false;
        }

        int colonIndex = rawHost.IndexOf(':');
        if (colonIndex >= 0)
        {
            // 若存在多个冒号，说明是裸 IPv6 地址
            if (rawHost[(colonIndex + 1)..].Contains(':'))
            {
                return false;
            }

            ReadOnlySpan<char> portSpan = rawHost[(colonIndex + 1)..];
            if (!portSpan.IsEmpty && (!int.TryParse(portSpan, out int port) || port < 1 || port > 65535))
            {
                return false;
            }

            rawHost = rawHost[..colonIndex];
        }

        return DomainValidator.TryNormalizeDomain(rawHost, out domain);
    }

    private static bool IsAsciiPrefix(ReadOnlySpan<byte> data, string ascii)
    {
        if (data.Length < ascii.Length)
        {
            return false;
        }

        for (int i = 0; i < ascii.Length; i++)
        {
            if (data[i] != (byte)ascii[i])
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsPrefixOfMethod(ReadOnlySpan<byte> data, string method)
    {
        for (int i = 0; i < data.Length; i++)
        {
            if (data[i] != (byte)method[i])
            {
                return false;
            }
        }

        return true;
    }
}
