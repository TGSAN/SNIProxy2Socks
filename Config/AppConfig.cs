using System.Text.Json;
using System.Text.Json.Serialization;

namespace SNIProxy2Socks.Config;

/// <summary>
/// 服务端主配置模型。
/// </summary>
public sealed class AppConfig
{
    [JsonPropertyName("address")]
    public string Address { get; set; } = "127.0.0.1";

    [JsonPropertyName("port")]
    public int Port { get; set; } = 1080;

    [JsonPropertyName("settings")]
    public SnifferSettings Settings { get; set; } = new();

    [JsonPropertyName("rule")]
    public Dictionary<string, UserRuleConfig> Rule { get; set; } = new(StringComparer.Ordinal);
}

/// <summary>
/// 缓存与协议嗅探设置。
/// </summary>
public sealed class SnifferSettings
{
    [JsonPropertyName("cache_size")]
    public int CacheSize { get; set; } = 10000;

    [JsonPropertyName("sniffer_http")]
    public bool SnifferHttp { get; set; } = true;

    [JsonPropertyName("sniffer_tls")]
    public bool SnifferTls { get; set; } = true;

    [JsonPropertyName("sniffer_quic")]
    public bool SnifferQuic { get; set; } = true;

    [JsonPropertyName("dns_hijack")]
    public bool DnsHijack { get; set; } = false;

    [JsonPropertyName("dns_fallback_system")]
    public bool DnsFallbackSystem { get; set; } = false;

    [JsonPropertyName("sniffer_timeout_ms")]
    public int SnifferTimeoutMs { get; set; } = 500;

    [JsonPropertyName("dns_timeout_ms")]
    public int DnsTimeoutMs { get; set; } = 5000;

    [JsonPropertyName("connect_timeout_ms")]
    public int ConnectTimeoutMs { get; set; } = 10000;

    [JsonPropertyName("happy_eyeballs_delay_ms")]
    public int HappyEyeballsDelayMs { get; set; } = 250;

    [JsonPropertyName("udp_session_timeout_seconds")]
    public int UdpSessionTimeoutSeconds { get; set; } = 120;

    [JsonPropertyName("log_level")]
    public string LogLevel { get; set; } = "info";
}

/// <summary>
/// 单个 SOCKS5 用户的鉴权密码及 DNS 规则配置。
/// </summary>
public sealed class UserRuleConfig
{
    [JsonPropertyName("password")]
    public string Password { get; set; } = string.Empty;

    [JsonPropertyName("dns")]
    public List<string> Dns { get; set; } = [];
}

[JsonSourceGenerationOptions(
    ReadCommentHandling = JsonCommentHandling.Skip,
    AllowTrailingCommas = true,
    PropertyNameCaseInsensitive = true)]
[JsonSerializable(typeof(AppConfig))]
internal sealed partial class AppConfigJsonContext : JsonSerializerContext;
