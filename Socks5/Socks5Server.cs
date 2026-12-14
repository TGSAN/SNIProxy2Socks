using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Dns;
using SNIProxy2Socks.Logging;

namespace SNIProxy2Socks.Socks5;

/// <summary>
/// SNIProxy2Socks SOCKS5 服务端（单端口同时监听 TCP 与 UDP）。
/// </summary>
public sealed class Socks5Server : IAsyncDisposable
{
    private readonly ValidatedConfig _config;
    private readonly DnsCache _dnsCache;
    private readonly Dictionary<string, UserContext> _users;
    private readonly ServerLogger _logger;
    private readonly Socket _tcpListener;
    private readonly UdpRelayManager _udpRelay;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<long, Task> _handlers = new();
    private readonly LogThrottle _acceptLogThrottle = new(TimeSpan.FromSeconds(5));
    private long _nextHandlerId;
    private Task? _acceptTask;

    public int ListenPort { get; }
    public DnsCache DnsCache => _dnsCache;

    public Socks5Server(
        ValidatedConfig config,
        Action<string>? log = null,
        TimeProvider? timeProvider = null,
        RemoteCertificateValidationCallback? testDnsCertCallback = null,
        LogLevel? logLevelOverride = null)
    {
        _config = config;
        _logger = new ServerLogger(logLevelOverride ?? config.LogLevel, log ?? Console.WriteLine);
        _dnsCache = new DnsCache(config.Settings.CacheSize, timeProvider);
        _users = new Dictionary<string, UserContext>(StringComparer.Ordinal);
        Action<string>? resolverDebugLog = _logger.IsEnabled(LogLevel.Debug) ? _logger.Debug : null;

        foreach ((string userName, ValidatedUserRule rule) in config.Rules)
        {
            var resolver = new UserDnsResolver(
                userName,
                rule.DnsUpstreams,
                _dnsCache,
                config.Settings.DnsTimeoutMs,
                testDnsCertCallback,
                config.Settings.HappyEyeballsDelayMs,
                config.Settings.ConnectTimeoutMs,
                config.Settings.DnsFallbackSystem,
                debugLog: resolverDebugLog);
            _users[userName] = new UserContext(userName, rule.Password, resolver);
        }

        int maxAttempts = config.Port == 0 ? 8 : 1;
        for (int attempt = 1; ; attempt++)
        {
            var tcpListener = new Socket(config.ListenAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                if (config.ListenAddress.Equals(IPAddress.IPv6Any))
                {
                    tcpListener.DualMode = true;
                }
                tcpListener.Bind(new IPEndPoint(config.ListenAddress, config.Port));
                tcpListener.Listen(512);
                int boundPort = ((IPEndPoint)tcpListener.LocalEndPoint!).Port;

                _udpRelay = new UdpRelayManager(config.ListenAddress, boundPort, config.Settings, _logger);
                _tcpListener = tcpListener;
                ListenPort = boundPort;
                break;
            }
            catch (SocketException) when (attempt < maxAttempts)
            {
                tcpListener.Dispose();
            }
            catch
            {
                tcpListener.Dispose();
                foreach (UserContext user in _users.Values)
                {
                    user.Resolver.DisposeAsync().AsTask().GetAwaiter().GetResult();
                }
                throw;
            }
        }
    }

    public void Start()
    {
        _udpRelay.Start();
        _acceptTask = Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            Socket clientSocket;
            try
            {
                clientSocket = await _tcpListener.AcceptAsync(ct).ConfigureAwait(false);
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
                if (ex.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionAborted)
                {
                    continue;
                }

                if (_acceptLogThrottle.TryAcquire(out long suppressed))
                {
                    string extra = suppressed > 0 ? $" (+{suppressed})" : string.Empty;
                    _logger.Error($"accept {ex.Message}{extra}");
                }

                try
                {
                    await Task.Delay(100, ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                continue;
            }

            long id = Interlocked.Increment(ref _nextHandlerId);
            Task t = Task.Run(async () =>
            {
                try
                {
                    await TcpProxyHandler.HandleClientAsync(clientSocket, _users, _config.Settings, _udpRelay, _logger, ct)
                        .ConfigureAwait(false);
                }
                finally
                {
                    _handlers.TryRemove(id, out _);
                }
            });
            _handlers.TryAdd(id, t);
            if (t.IsCompleted)
            {
                _handlers.TryRemove(id, out _);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _tcpListener.Dispose();

        if (_acceptTask is not null)
        {
            try { await _acceptTask.ConfigureAwait(false); } catch { }
        }

        if (!_handlers.IsEmpty)
        {
            try
            {
                await Task.WhenAll(_handlers.Values.ToArray())
                    .WaitAsync(TimeSpan.FromSeconds(5))
                    .ConfigureAwait(false);
            }
            catch
            {
                // 超时或连接取消异常忽略
            }
        }

        await _udpRelay.DisposeAsync().ConfigureAwait(false);

        foreach (UserContext user in _users.Values)
        {
            await user.Resolver.DisposeAsync().ConfigureAwait(false);
        }

        _cts.Dispose();
    }
}
