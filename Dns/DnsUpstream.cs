using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Socks5;

namespace SNIProxy2Socks.Dns;

public interface IDnsUpstream : IAsyncDisposable
{
    DnsUpstreamEndpoint Endpoint { get; }
    Task<DnsParsedResponse> QueryAsync(byte[] queryWire, ushort txId, CancellationToken ct);
    Task<byte[]?> QueryRawAsync(byte[] queryWire, ushort txId, CancellationToken ct);
}

public static class DnsUpstreamFactory
{
    public static IDnsUpstream Create(
        DnsUpstreamEndpoint endpoint,
        RemoteCertificateValidationCallback? certValidationCallback = null,
        int happyEyeballsDelayMs = HappyEyeballsConnector.DefaultAttemptDelayMs,
        int connectTimeoutMs = 10000)
    {
        return endpoint.Transport switch
        {
            DnsTransportType.Udp => new UdpDnsUpstream(endpoint, happyEyeballsDelayMs, connectTimeoutMs),
            DnsTransportType.Tcp => new TcpDnsUpstream(endpoint, happyEyeballsDelayMs, connectTimeoutMs),
            DnsTransportType.Tls => new DotDnsUpstream(endpoint, certValidationCallback, happyEyeballsDelayMs, connectTimeoutMs),
            DnsTransportType.Https => new DohDnsUpstream(endpoint, certValidationCallback, happyEyeballsDelayMs, connectTimeoutMs),
            _ => throw new NotSupportedException($"unsupported dns transport: {endpoint.Transport}")
        };
    }

    internal static async Task<byte[]?> QueryTcpFrameRawAsync(
        Stream stream,
        byte[] queryWire,
        ushort expectedTxId,
        CancellationToken ct)
    {
        byte[] framed = new byte[2 + queryWire.Length];
        BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)queryWire.Length);
        queryWire.CopyTo(framed, 2);

        await stream.WriteAsync(framed, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        byte[] lenBuf = new byte[2];
        await stream.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);
        int respLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
        if (respLen < 12)
        {
            return null;
        }

        byte[] respBuf = new byte[respLen];
        await stream.ReadExactlyAsync(respBuf, ct).ConfigureAwait(false);
        ushort respId = BinaryPrimitives.ReadUInt16BigEndian(respBuf.AsSpan(0, 2));
        return respId == expectedTxId ? respBuf : null;
    }

    internal static DnsParsedResponse ParseOrEmpty(byte[]? raw, ushort expectedTxId, bool validateTxId)
    {
        return raw is null
            ? new DnsParsedResponse(false, false, 0, Array.Empty<IPAddress>(), 0)
            : DnsMessage.ParseResponse(raw, expectedTxId, validateTxId);
    }
}

internal sealed class UdpDnsUpstream(
    DnsUpstreamEndpoint endpoint,
    int happyEyeballsDelayMs = HappyEyeballsConnector.DefaultAttemptDelayMs,
    int connectTimeoutMs = 10000) : IDnsUpstream
{
    public DnsUpstreamEndpoint Endpoint { get; } = endpoint;

    public async Task<DnsParsedResponse> QueryAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        byte[]? raw = await QueryRawAsync(queryWire, txId, ct).ConfigureAwait(false);
        return DnsUpstreamFactory.ParseOrEmpty(raw, txId, validateTxId: true);
    }

    public async Task<byte[]?> QueryRawAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        bool parsedIp = IPAddress.TryParse(Endpoint.Host, out IPAddress? ip);
        using Socket socket = parsedIp
            ? new Socket(ip!.AddressFamily, SocketType.Dgram, ProtocolType.Udp)
            : new Socket(SocketType.Dgram, ProtocolType.Udp);

        if (parsedIp)
        {
            await socket.ConnectAsync(new IPEndPoint(ip!, Endpoint.Port), ct).ConfigureAwait(false);
        }
        else
        {
            await socket.ConnectAsync(Endpoint.Host, Endpoint.Port, ct).ConfigureAwait(false);
        }

        await socket.SendAsync(queryWire, SocketFlags.None, ct).ConfigureAwait(false);

        byte[] recvBuf = new byte[65535];
        while (true)
        {
            int n = await socket.ReceiveAsync(recvBuf, SocketFlags.None, ct).ConfigureAwait(false);
            if (n < 12)
            {
                continue;
            }

            ushort respId = BinaryPrimitives.ReadUInt16BigEndian(recvBuf.AsSpan(0, 2));
            if (respId != txId)
            {
                continue;
            }

            ushort flags = BinaryPrimitives.ReadUInt16BigEndian(recvBuf.AsSpan(2, 2));
            bool truncated = (flags & 0x0200) != 0;
            if (truncated)
            {
                // TC=1 截断时降级到同地址 TCP 重试（通过 Happy Eyeballs v2 建连）
                (Socket? tcpSocket, _) = await HappyEyeballsConnector.ConnectHostAsync(
                    Endpoint.Host,
                    (ushort)Endpoint.Port,
                    connectTimeoutMs,
                    happyEyeballsDelayMs,
                    ct).ConfigureAwait(false);
                if (tcpSocket is null)
                {
                    return null;
                }

                await using var stream = new NetworkStream(tcpSocket, ownsSocket: true);
                return await DnsUpstreamFactory.QueryTcpFrameRawAsync(stream, queryWire, txId, ct).ConfigureAwait(false);
            }

            return recvBuf[..n];
        }
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

internal sealed class TcpDnsUpstream(
    DnsUpstreamEndpoint endpoint,
    int happyEyeballsDelayMs = HappyEyeballsConnector.DefaultAttemptDelayMs,
    int connectTimeoutMs = 10000) : IDnsUpstream
{
    public DnsUpstreamEndpoint Endpoint { get; } = endpoint;

    public async Task<DnsParsedResponse> QueryAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        byte[]? raw = await QueryRawAsync(queryWire, txId, ct).ConfigureAwait(false);
        return DnsUpstreamFactory.ParseOrEmpty(raw, txId, validateTxId: true);
    }

    public async Task<byte[]?> QueryRawAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        (Socket? socket, byte errorReply) = await HappyEyeballsConnector.ConnectHostAsync(
            Endpoint.Host,
            (ushort)Endpoint.Port,
            connectTimeoutMs,
            happyEyeballsDelayMs,
            ct).ConfigureAwait(false);
        if (socket is null)
        {
            throw new SocketException((int)HappyEyeballsConnector.MapReplyToSocketError(errorReply));
        }

        await using var stream = new NetworkStream(socket, ownsSocket: true);
        return await DnsUpstreamFactory.QueryTcpFrameRawAsync(stream, queryWire, txId, ct).ConfigureAwait(false);
    }

    public ValueTask DisposeAsync() => ValueTask.CompletedTask;
}

internal sealed class DotDnsUpstream(
    DnsUpstreamEndpoint endpoint,
    RemoteCertificateValidationCallback? certValidationCallback = null,
    int happyEyeballsDelayMs = HappyEyeballsConnector.DefaultAttemptDelayMs,
    int connectTimeoutMs = 10000) : IDnsUpstream
{
    private const int MaxPoolSize = 4;
    private const long IdleTimeoutMs = 45_000;
    private readonly ConcurrentBag<PooledConnection> _pool = new();
    private readonly SemaphoreSlim _concurrency = new(16, 16);

    public DnsUpstreamEndpoint Endpoint { get; } = endpoint;

    private sealed class PooledConnection(Socket socket, SslStream ssl) : IAsyncDisposable
    {
        public Socket Socket { get; } = socket;
        public SslStream Ssl { get; } = ssl;
        public long LastUsedTick { get; set; } = Environment.TickCount64;

        public async ValueTask DisposeAsync()
        {
            await Ssl.DisposeAsync().ConfigureAwait(false);
            Socket.Dispose();
        }
    }

    public async Task<DnsParsedResponse> QueryAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        byte[]? raw = await QueryRawAsync(queryWire, txId, ct).ConfigureAwait(false);
        return DnsUpstreamFactory.ParseOrEmpty(raw, txId, validateTxId: true);
    }

    public async Task<byte[]?> QueryRawAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        await _concurrency.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await QueryRawCoreAsync(queryWire, txId, ct).ConfigureAwait(false);
        }
        finally
        {
            _concurrency.Release();
        }
    }

    private async Task<byte[]?> QueryRawCoreAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        // 先尝试复用连接池中的未过期空闲连接；若旧连接已关闭或返回无效响应，则透明新建连接重试一次
        while (_pool.TryTake(out PooledConnection? pooled))
        {
            if (Environment.TickCount64 - pooled.LastUsedTick > IdleTimeoutMs || !pooled.Socket.Connected)
            {
                await pooled.DisposeAsync().ConfigureAwait(false);
                continue;
            }

            try
            {
                byte[]? res = await DnsUpstreamFactory
                    .QueryTcpFrameRawAsync(pooled.Ssl, queryWire, txId, ct)
                    .ConfigureAwait(false);
                if (res is not null)
                {
                    ReturnOrDispose(pooled);
                    return res;
                }

                await pooled.DisposeAsync().ConfigureAwait(false);
                break;
            }
            catch
            {
                await pooled.DisposeAsync().ConfigureAwait(false);
                if (ct.IsCancellationRequested)
                {
                    throw;
                }
                break;
            }
        }

        PooledConnection fresh = await OpenConnectionAsync(ct).ConfigureAwait(false);
        bool keep = false;
        try
        {
            byte[]? res = await DnsUpstreamFactory
                .QueryTcpFrameRawAsync(fresh.Ssl, queryWire, txId, ct)
                .ConfigureAwait(false);
            if (res is not null)
            {
                keep = true;
                ReturnOrDispose(fresh);
            }
            return res;
        }
        finally
        {
            if (!keep)
            {
                await fresh.DisposeAsync().ConfigureAwait(false);
            }
        }
    }

    private void ReturnOrDispose(PooledConnection conn)
    {
        if (conn.Socket.Connected && _pool.Count < MaxPoolSize)
        {
            conn.LastUsedTick = Environment.TickCount64;
            _pool.Add(conn);
        }
        else
        {
            _ = conn.DisposeAsync();
        }
    }

    private async Task<PooledConnection> OpenConnectionAsync(CancellationToken ct)
    {
        (Socket? socket, byte errorReply) = await HappyEyeballsConnector.ConnectHostAsync(
            Endpoint.Host,
            (ushort)Endpoint.Port,
            connectTimeoutMs,
            happyEyeballsDelayMs,
            ct).ConfigureAwait(false);
        if (socket is null)
        {
            throw new SocketException((int)HappyEyeballsConnector.MapReplyToSocketError(errorReply));
        }

        try
        {
            var ssl = new SslStream(new NetworkStream(socket, ownsSocket: true), leaveInnerStreamOpen: false, certValidationCallback);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = Endpoint.Host
            }, ct).ConfigureAwait(false);

            return new PooledConnection(socket, ssl);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        while (_pool.TryTake(out PooledConnection? conn))
        {
            await conn.DisposeAsync().ConfigureAwait(false);
        }
    }
}

internal sealed class DohDnsUpstream : IDnsUpstream
{
    private static readonly MediaTypeHeaderValue DnsMessageMediaType = new("application/dns-message");
    private readonly HttpClient _httpClient;

    public DnsUpstreamEndpoint Endpoint { get; }

    public DohDnsUpstream(
        DnsUpstreamEndpoint endpoint,
        RemoteCertificateValidationCallback? certValidationCallback = null,
        int happyEyeballsDelayMs = HappyEyeballsConnector.DefaultAttemptDelayMs,
        int connectTimeoutMs = 10000)
    {
        Endpoint = endpoint;
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            EnableMultipleHttp2Connections = true,
            AutomaticDecompression = DecompressionMethods.None,
            UseProxy = false,
            ConnectTimeout = TimeSpan.FromSeconds(10),
            ConnectCallback = async (context, cancellationToken) =>
            {
                (Socket? socket, byte errorReply) = await HappyEyeballsConnector.ConnectHostAsync(
                    context.DnsEndPoint.Host,
                    (ushort)context.DnsEndPoint.Port,
                    connectTimeoutMs,
                    happyEyeballsDelayMs,
                    cancellationToken).ConfigureAwait(false);
                if (socket is null)
                {
                    throw new SocketException((int)HappyEyeballsConnector.MapReplyToSocketError(errorReply));
                }

                return new NetworkStream(socket, ownsSocket: true);
            }
        };
        if (certValidationCallback is not null)
        {
            handler.SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = certValidationCallback
            };
        }

        _httpClient = new HttpClient(handler, disposeHandler: true)
        {
            MaxResponseContentBufferSize = 65535
        };
    }

    public async Task<DnsParsedResponse> QueryAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        byte[]? raw = await QueryRawAsync(queryWire, txId, ct).ConfigureAwait(false);
        return DnsUpstreamFactory.ParseOrEmpty(raw, expectedTxId: 0, validateTxId: false);
    }

    public async Task<byte[]?> QueryRawAsync(byte[] queryWire, ushort txId, CancellationToken ct)
    {
        // RFC 8484 建议 DoH 请求将 DNS Transaction ID 置 0 以利于 HTTP 缓存
        byte[] dohWire = new byte[queryWire.Length];
        queryWire.CopyTo(dohWire, 0);
        dohWire[0] = 0;
        dohWire[1] = 0;

        using var request = new HttpRequestMessage(HttpMethod.Post, Endpoint.HttpUri)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
            Content = new ByteArrayContent(dohWire)
        };
        request.Content.Headers.ContentType = DnsMessageMediaType;
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

        using HttpResponseMessage response = await _httpClient
            .SendAsync(request, HttpCompletionOption.ResponseContentRead, ct)
            .ConfigureAwait(false);
        response.EnsureSuccessStatusCode();

        byte[] body = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        return body.Length >= 12 ? body : null;
    }

    public ValueTask DisposeAsync()
    {
        _httpClient.Dispose();
        return ValueTask.CompletedTask;
    }
}
