using System.Net;
using System.Text;
using System.Text.Json;
using SNIProxy2Socks.Logging;

namespace SNIProxy2Socks.Config;

/// <summary>
/// 支持的 DNS 上游传输协议类型。
/// </summary>
public enum DnsTransportType
{
    Udp,
    Tcp,
    Tls,
    Https
}

/// <summary>
/// 解析后的单条 DNS 上游端点描述。
/// </summary>
public sealed record DnsUpstreamEndpoint(
    string RawUri,
    DnsTransportType Transport,
    string Host,
    int Port,
    Uri? HttpUri);

/// <summary>
/// 校验并归一化后的运行期配置。
/// </summary>
public sealed class ValidatedConfig
{
    public required IPAddress ListenAddress { get; init; }
    public required int Port { get; init; }
    public required SnifferSettings Settings { get; init; }
    public required IReadOnlyDictionary<string, ValidatedUserRule> Rules { get; init; }
    public LogLevel LogLevel { get; init; } = LogLevel.Info;
}

/// <summary>
/// 单个用户的运行期鉴权与 DNS 上游配置。
/// </summary>
public sealed class ValidatedUserRule
{
    public required string UserName { get; init; }
    public required string Password { get; init; }
    public required IReadOnlyList<DnsUpstreamEndpoint> DnsUpstreams { get; init; }
}

/// <summary>
/// 配置文件加载与校验器。
/// </summary>
public static class ConfigLoader
{
    public static ValidatedConfig LoadFromFile(string path, Action<string>? warn = null)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException($"config file not found: {path}", path);
        }

        string json = File.ReadAllText(path);
        return Parse(json, warn);
    }

    public static ValidatedConfig Parse(string json, Action<string>? warn = null)
    {
        warn ??= static msg => Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} WARN {msg}");

        AppConfig? raw = JsonSerializer.Deserialize(json, AppConfigJsonContext.Default.AppConfig);
        if (raw is null)
        {
            throw new InvalidOperationException("empty or invalid JSON config");
        }

        return Validate(raw, warn, allowEphemeralPort: false);
    }

    internal static ValidatedConfig Validate(
        AppConfig raw,
        Action<string>? warn = null,
        bool allowEphemeralPort = false)
    {
        warn ??= static msg => Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} WARN {msg}");

        if (!IPAddress.TryParse(raw.Address?.Trim(), out IPAddress? listenAddress))
        {
            throw new InvalidOperationException($"invalid address: '{raw.Address}'");
        }

        int minPort = allowEphemeralPort ? 0 : 1;
        if (raw.Port < minPort || raw.Port > 65535)
        {
            throw new InvalidOperationException($"port out of range ({minPort}..65535): {raw.Port}");
        }

        SnifferSettings settings = raw.Settings ?? new SnifferSettings();
        if (settings.CacheSize < 0)
        {
            warn($"negative cache_size ({settings.CacheSize}), clamped to 0");
            settings.CacheSize = 0;
        }
        if (settings.SnifferTimeoutMs <= 0)
        {
            settings.SnifferTimeoutMs = 500;
        }
        if (settings.DnsTimeoutMs <= 0)
        {
            settings.DnsTimeoutMs = 5000;
        }
        if (settings.ConnectTimeoutMs <= 0)
        {
            settings.ConnectTimeoutMs = 10000;
        }
        if (settings.HappyEyeballsDelayMs < 10 || settings.HappyEyeballsDelayMs > 5000)
        {
            int rawVal = settings.HappyEyeballsDelayMs;
            int clamped = Math.Clamp(rawVal, 10, 5000);
            warn($"happy_eyeballs_delay_ms ({rawVal}) out of range, clamped to {clamped}");
            settings.HappyEyeballsDelayMs = clamped;
        }
        if (settings.UdpSessionTimeoutSeconds <= 0)
        {
            settings.UdpSessionTimeoutSeconds = 120;
        }

        LogLevel parsedLogLevel = LogLevel.Info;
        if (!string.IsNullOrWhiteSpace(settings.LogLevel)
            && !LogLevelParser.TryParse(settings.LogLevel, out parsedLogLevel))
        {
            warn($"invalid log_level '{settings.LogLevel}', fallback to 'info'");
            parsedLogLevel = LogLevel.Info;
        }
        settings.LogLevel = LogLevelParser.ToConfigString(parsedLogLevel);

        var rules = new Dictionary<string, ValidatedUserRule>(StringComparer.Ordinal);
        if (raw.Rule is not null)
        {
            foreach ((string userName, UserRuleConfig? userConfig) in raw.Rule)
            {
                if (string.IsNullOrEmpty(userName))
                {
                    warn("ignored empty username rule");
                    continue;
                }

                if (userConfig is null)
                {
                    warn($"user '{userName}': null rule ignored");
                    continue;
                }

                var endpoints = new List<DnsUpstreamEndpoint>();
                if (userConfig.Dns is not null)
                {
                    foreach (string rawDns in userConfig.Dns)
                    {
                        if (TryParseDnsEndpoint(rawDns, out DnsUpstreamEndpoint? endpoint, out string? error))
                        {
                            endpoints.Add(endpoint!);
                        }
                        else
                        {
                            warn($"user '{userName}': invalid dns '{rawDns}' ({error})");
                        }
                    }
                }

                if (endpoints.Count == 0)
                {
                    warn($"user '{userName}': no valid dns upstreams");
                }

                string password = userConfig.Password ?? string.Empty;
                if (Encoding.UTF8.GetByteCount(userName) > 255 || Encoding.UTF8.GetByteCount(password) > 255)
                {
                    warn($"user '{userName}': credentials exceed 255 UTF-8 bytes");
                }

                rules[userName] = new ValidatedUserRule
                {
                    UserName = userName,
                    Password = password,
                    DnsUpstreams = endpoints
                };
            }
        }

        if (rules.Count == 0)
        {
            warn("no user rules defined; all auth requests will fail");
        }

        return new ValidatedConfig
        {
            ListenAddress = listenAddress,
            Port = raw.Port,
            Settings = settings,
            Rules = rules,
            LogLevel = parsedLogLevel
        };
    }

    public static bool TryParseDnsEndpoint(
        string? rawUri,
        out DnsUpstreamEndpoint? endpoint,
        out string? error)
    {
        endpoint = null;
        error = null;

        if (string.IsNullOrWhiteSpace(rawUri))
        {
            error = "empty uri";
            return false;
        }

        string trimmed = rawUri.Trim();
        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? uri))
        {
            error = "invalid uri";
            return false;
        }

        DnsTransportType transport;
        int defaultPort;
        switch (uri.Scheme.ToLowerInvariant())
        {
            case "udp":
                transport = DnsTransportType.Udp;
                defaultPort = 53;
                break;
            case "tcp":
                transport = DnsTransportType.Tcp;
                defaultPort = 53;
                break;
            case "tls":
                transport = DnsTransportType.Tls;
                defaultPort = 853;
                break;
            case "https":
                transport = DnsTransportType.Https;
                defaultPort = 443;
                break;
            default:
                error = $"unsupported scheme '{uri.Scheme}'";
                return false;
        }

        string host = uri.DnsSafeHost;
        if (string.IsNullOrWhiteSpace(host))
        {
            error = "empty host";
            return false;
        }

        // 若主机部分看似 IPv6 字面量或含冒号，必须能被 IPAddress.TryParse 解析，防止类似 [2400:3200:baba13] 的畸形输入
        if (uri.HostNameType == UriHostNameType.IPv6 || host.Contains(':'))
        {
            if (!IPAddress.TryParse(host, out _))
            {
                error = $"invalid ipv6 '{host}'";
                return false;
            }
        }

        int port = uri.IsDefaultPort ? defaultPort : uri.Port;
        if (port is < 1 or > 65535)
        {
            error = $"invalid port {port}";
            return false;
        }

        endpoint = new DnsUpstreamEndpoint(
            RawUri: trimmed,
            Transport: transport,
            Host: host,
            Port: port,
            HttpUri: transport == DnsTransportType.Https ? uri : null);
        return true;
    }
}
