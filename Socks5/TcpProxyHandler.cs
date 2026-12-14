using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Dns;
using SNIProxy2Socks.Logging;
using SNIProxy2Socks.Sniffer;

namespace SNIProxy2Socks.Socks5;

/// <summary>
/// SOCKS5 TCP 请求与流式代理处理器（含鉴权、CONNECT 嗅探与双向转发）。
/// </summary>
internal static class TcpProxyHandler
{
    private const int MaxSniffBufferBytes = 16384;
    private const int RelayBufferSize = 32768;
    private static readonly LogThrottle AuthFailLogThrottle = new(TimeSpan.FromSeconds(5));

    public static async Task HandleClientAsync(
        Socket clientSocket,
        IReadOnlyDictionary<string, UserContext> users,
        SnifferSettings settings,
        UdpRelayManager udpRelay,
        ServerLogger logger,
        CancellationToken serverCt)
    {
        string remoteDesc = "unknown";

        using (clientSocket)
        try
        {
            clientSocket.NoDelay = true;
            Socks5Constants.EnableTcpKeepAlive(clientSocket);
            remoteDesc = clientSocket.RemoteEndPoint?.ToString() ?? "unknown";

            await using var clientStream = new NetworkStream(clientSocket, ownsSocket: false);

            // 握手、鉴权与请求头读取阶段限制超时，防止 Slowloris 半连接永久挂起
            UserContext? user;
            Socks5Address dstAddr;
            byte cmd;

            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt))
            {
                handshakeCts.CancelAfter(settings.ConnectTimeoutMs);
                CancellationToken hsCt = handshakeCts.Token;

                // 1. SOCKS5 方法协商：强制用户名/密码鉴权 (0x02)
                user = await AuthenticateAsync(clientStream, remoteDesc, users, logger, hsCt)
                    .ConfigureAwait(false);
                if (user is null)
                {
                    return;
                }

                // 2. 读取 SOCKS5 请求头
                byte[] reqHeader = new byte[4];
                await clientStream.ReadExactlyAsync(reqHeader, hsCt).ConfigureAwait(false);
                if (reqHeader[0] != Socks5Constants.Version)
                {
                    return;
                }

                cmd = reqHeader[1];
                byte atyp = reqHeader[3];
                Socks5Address? maybeDst = await Socks5Constants.ReadAddressAsync(clientStream, atyp, hsCt)
                    .ConfigureAwait(false);
                if (maybeDst is null)
                {
                    await Socks5Constants.SendReplyAsync(
                        clientStream,
                        Socks5Constants.ReplyAddressTypeNotSupported,
                        Socks5Constants.GetSafeBindAddress(clientSocket, udpRelay.ListenPort),
                        hsCt).ConfigureAwait(false);
                    return;
                }

                dstAddr = maybeDst.Value;
            }

            switch (cmd)
            {
                case Socks5Constants.CmdConnect:
                    await HandleConnectAsync(clientSocket, clientStream, user, dstAddr, settings, logger, serverCt)
                        .ConfigureAwait(false);
                    break;

                case Socks5Constants.CmdUdpAssociate:
                    await udpRelay.HandleUdpAssociateAsync(clientSocket, clientStream, user, dstAddr, serverCt)
                        .ConfigureAwait(false);
                    break;

                default:
                    await Socks5Constants.SendReplyAsync(
                        clientStream,
                        Socks5Constants.ReplyCommandNotSupported,
                        Socks5Constants.GetSafeBindAddress(clientSocket, udpRelay.ListenPort),
                        serverCt).ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException)
        {
            // 服务端关闭或超时
        }
        catch (EndOfStreamException)
        {
            // 客户端提前断开
        }
        catch (IOException)
        {
            // 网络流异常断开
        }
        catch (SocketException)
        {
            // Socket 断开
        }
        catch (Exception ex)
        {
            logger.Error($"tcp {remoteDesc}: {ex.Message}");
        }
    }

    private static async Task<UserContext?> AuthenticateAsync(
        NetworkStream stream,
        string remoteDesc,
        IReadOnlyDictionary<string, UserContext> users,
        ServerLogger logger,
        CancellationToken ct)
    {
        byte[] greeting = new byte[2];
        await stream.ReadExactlyAsync(greeting, ct).ConfigureAwait(false);
        if (greeting[0] != Socks5Constants.Version || greeting[1] == 0)
        {
            return null;
        }

        byte[] methods = new byte[greeting[1]];
        await stream.ReadExactlyAsync(methods, ct).ConfigureAwait(false);

        bool supportsUserPass = false;
        foreach (byte m in methods)
        {
            if (m == Socks5Constants.AuthMethodUserPass)
            {
                supportsUserPass = true;
                break;
            }
        }

        if (!supportsUserPass)
        {
            await stream.WriteAsync(new byte[] { Socks5Constants.Version, Socks5Constants.AuthMethodNoAcceptable }, ct)
                .ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
            if (AuthFailLogThrottle.TryAcquire(out long suppressed))
            {
                string extra = suppressed > 0 ? $" (+{suppressed})" : string.Empty;
                logger.Warn($"tcp auth rejected {remoteDesc}: no user/pass method{extra}");
            }
            return null;
        }

        await stream.WriteAsync(new byte[] { Socks5Constants.Version, Socks5Constants.AuthMethodUserPass }, ct)
            .ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);

        // RFC 1929: VER(1) ULEN(1) UNAME PLEN(1) PASSWD
        byte[] authVerAndUlen = new byte[2];
        await stream.ReadExactlyAsync(authVerAndUlen, ct).ConfigureAwait(false);
        if (authVerAndUlen[0] != Socks5Constants.AuthSubnegotiationVersion)
        {
            await stream.WriteAsync(new byte[] { Socks5Constants.AuthSubnegotiationVersion, Socks5Constants.AuthFailure }, ct)
                .ConfigureAwait(false);
            return null;
        }

        int ulen = authVerAndUlen[1];
        byte[] unameBytes = new byte[ulen];
        if (ulen > 0)
        {
            await stream.ReadExactlyAsync(unameBytes, ct).ConfigureAwait(false);
        }

        byte[] plenBuf = new byte[1];
        await stream.ReadExactlyAsync(plenBuf, ct).ConfigureAwait(false);
        int plen = plenBuf[0];
        byte[] passwdBytes = new byte[plen];
        if (plen > 0)
        {
            await stream.ReadExactlyAsync(passwdBytes, ct).ConfigureAwait(false);
        }

        string username = Encoding.UTF8.GetString(unameBytes);
        bool authenticated = false;
        if (users.TryGetValue(username, out UserContext? user))
        {
            authenticated = CryptographicOperations.FixedTimeEquals(passwdBytes, user.PasswordBytes);
        }

        if (!authenticated || user is null)
        {
            await stream.WriteAsync(new byte[] { Socks5Constants.AuthSubnegotiationVersion, Socks5Constants.AuthFailure }, ct)
                .ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
            if (AuthFailLogThrottle.TryAcquire(out long suppressed))
            {
                string extra = suppressed > 0 ? $" (+{suppressed})" : string.Empty;
                logger.Warn($"tcp auth failed {remoteDesc} user={username}{extra}");
            }
            return null;
        }

        await stream.WriteAsync(new byte[] { Socks5Constants.AuthSubnegotiationVersion, Socks5Constants.AuthSuccess }, ct)
            .ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
        return user;
    }

    private static async Task HandleConnectAsync(
        Socket clientSocket,
        NetworkStream clientStream,
        UserContext user,
        Socks5Address dstAddr,
        SnifferSettings settings,
        ServerLogger logger,
        CancellationToken serverCt)
    {
        // DNS 劫持：开启 dns_hijack 且目标端口为 53 时，直接由对应规则的 DNS 上游代为解析
        if (settings.DnsHijack && dstAddr.Port == 53)
        {
            if (logger.IsEnabled(LogLevel.Debug))
            {
                logger.Debug($"tcp dns hijack user={user.UserName} dst={dstAddr}");
            }
            await HandleHijackedTcpDnsAsync(clientSocket, clientStream, user, settings, serverCt)
                .ConfigureAwait(false);
            return;
        }

        // 情况 A：具有 Redir-Host（ATYP=0x03 且为域名）
        if (dstAddr.HasRedirHost)
        {
            (Socket? targetSocket, byte errReply, bool resolvedAny) = await ConnectViaResolverAsync(
                user, dstAddr.Domain!, dstAddr.Port, settings, serverCt).ConfigureAwait(false);

            if (targetSocket is null)
            {
                if (!resolvedAny)
                {
                    logger.Warn($"tcp dns failed user={user.UserName} host={dstAddr.Domain}");
                    errReply = Socks5Constants.ReplyHostUnreachable;
                }
                else if (logger.IsEnabled(LogLevel.Debug))
                {
                    logger.Debug($"tcp connect failed user={user.UserName} dst={dstAddr} reply=0x{errReply:x2}");
                }

                await Socks5Constants.SendReplyAsync(
                    clientStream,
                    errReply,
                    Socks5Constants.GetSafeBindAddress(clientSocket, 0),
                    serverCt).ConfigureAwait(false);
                return;
            }

            using (targetSocket)
            {
                if (logger.IsEnabled(LogLevel.Debug))
                {
                    logger.Debug($"tcp user={user.UserName} host={dstAddr.Domain}:{dstAddr.Port} -> {targetSocket.RemoteEndPoint}");
                }
                Socks5Address bnd = targetSocket.LocalEndPoint is IPEndPoint localEp
                    ? Socks5Address.FromIpEndPoint(localEp)
                    : Socks5Constants.GetSafeBindAddress(clientSocket, 0);
                await Socks5Constants.SendReplyAsync(clientStream, Socks5Constants.ReplySucceeded, bnd, serverCt)
                    .ConfigureAwait(false);

                await RelayTcpAsync(clientSocket, targetSocket, initialPayload: ReadOnlyMemory<byte>.Empty, serverCt)
                    .ConfigureAwait(false);
            }
            return;
        }

        // 情况 B：无 Redir-Host（原始 IP 地址）
        IPAddress origIp = dstAddr.IpAddress!;
        bool anyTcpSniffer = settings.SnifferHttp || settings.SnifferTls;

        if (!anyTcpSniffer)
        {
            // 未开启任何 TCP 嗅探，直接连接原始 IP
            (Socket? directSocket, byte errReply) = await HappyEyeballsConnector.ConnectAsync(
                [origIp], dstAddr.Port, settings.ConnectTimeoutMs, settings.HappyEyeballsDelayMs, serverCt).ConfigureAwait(false);
            if (directSocket is null)
            {
                await Socks5Constants.SendReplyAsync(
                    clientStream,
                    errReply,
                    Socks5Constants.GetSafeBindAddress(clientSocket, 0),
                    serverCt).ConfigureAwait(false);
                return;
            }

            using (directSocket)
            {
                if (logger.IsEnabled(LogLevel.Debug))
                {
                    logger.Debug($"tcp user={user.UserName} raw={origIp}:{dstAddr.Port}");
                }
                Socks5Address bnd = directSocket.LocalEndPoint is IPEndPoint localEp
                    ? Socks5Address.FromIpEndPoint(localEp)
                    : Socks5Constants.GetSafeBindAddress(clientSocket, 0);
                await Socks5Constants.SendReplyAsync(clientStream, Socks5Constants.ReplySucceeded, bnd, serverCt)
                    .ConfigureAwait(false);

                await RelayTcpAsync(clientSocket, directSocket, initialPayload: ReadOnlyMemory<byte>.Empty, serverCt)
                    .ConfigureAwait(false);
            }
            return;
        }

        // 先发送 SOCKS5 成功应答，引导客户端发出 TLS ClientHello / HTTP 首包以便嗅探
        await Socks5Constants.SendReplyAsync(
            clientStream,
            Socks5Constants.ReplySucceeded,
            Socks5Constants.GetSafeBindAddress(clientSocket, 0),
            serverCt).ConfigureAwait(false);

        byte[] sniffBuffer = ArrayPool<byte>.Shared.Rent(MaxSniffBufferBytes);
        try
        {
            (int bufferedLen, string? sniffedDomain, bool eofBeforeData) = await SniffTcpFirstPacketAsync(
                clientStream, sniffBuffer, settings, serverCt).ConfigureAwait(false);

            if (eofBeforeData && bufferedLen == 0)
            {
                return;
            }

            Socket? targetSocket;
            if (!string.IsNullOrEmpty(sniffedDomain))
            {
                bool resolvedAny;
                (targetSocket, _, resolvedAny) = await ConnectViaResolverAsync(
                    user, sniffedDomain, dstAddr.Port, settings, serverCt).ConfigureAwait(false);

                if (targetSocket is null)
                {
                    if (!resolvedAny)
                    {
                        logger.Warn($"tcp dns failed user={user.UserName} sni={sniffedDomain}");
                    }
                    else if (logger.IsEnabled(LogLevel.Debug))
                    {
                        logger.Debug($"tcp connect failed user={user.UserName} dst={dstAddr} sni={sniffedDomain}");
                    }
                    return;
                }

                if (logger.IsEnabled(LogLevel.Debug))
                {
                    logger.Debug($"tcp user={user.UserName} sni={sniffedDomain}:{dstAddr.Port} -> {targetSocket.RemoteEndPoint}");
                }
            }
            else
            {
                // 无法嗅探出域名：直接通过原始 IP 地址由本机发出
                (targetSocket, _) = await HappyEyeballsConnector.ConnectAsync(
                    [origIp], dstAddr.Port, settings.ConnectTimeoutMs, settings.HappyEyeballsDelayMs, serverCt).ConfigureAwait(false);
                if (targetSocket is null)
                {
                    return;
                }

                if (logger.IsEnabled(LogLevel.Debug))
                {
                    logger.Debug($"tcp user={user.UserName} raw={origIp}:{dstAddr.Port}");
                }
            }

            using (targetSocket)
            {
                await RelayTcpAsync(
                    clientSocket,
                    targetSocket,
                    sniffBuffer.AsMemory(0, bufferedLen),
                    serverCt).ConfigureAwait(false);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(sniffBuffer);
        }
    }

    private static async Task HandleHijackedTcpDnsAsync(
        Socket clientSocket,
        NetworkStream clientStream,
        UserContext user,
        SnifferSettings settings,
        CancellationToken serverCt)
    {
        await Socks5Constants.SendReplyAsync(
            clientStream,
            Socks5Constants.ReplySucceeded,
            Socks5Constants.GetSafeBindAddress(clientSocket, 0),
            serverCt).ConfigureAwait(false);

        int idleTimeoutMs = settings.DnsTimeoutMs > 0
            ? Math.Min(Math.Max(settings.DnsTimeoutMs * 2, 1000), 15000)
            : 15000;
        byte[] lenBuf = new byte[2];

        while (!serverCt.IsCancellationRequested)
        {
            using var idleCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
            idleCts.CancelAfter(idleTimeoutMs);

            try
            {
                await clientStream.ReadExactlyAsync(lenBuf, idleCts.Token).ConfigureAwait(false);

                int msgLen = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (msgLen < 12)
                {
                    break;
                }

                byte[] queryBuf = new byte[msgLen];
                await clientStream.ReadExactlyAsync(queryBuf, idleCts.Token).ConfigureAwait(false);
                if (!DnsMessage.LooksLikeQuery(queryBuf))
                {
                    break;
                }

                byte[] resp = await user.Resolver.ForwardRawQueryAsync(queryBuf, serverCt).ConfigureAwait(false);
                byte[] framed = new byte[2 + resp.Length];
                BinaryPrimitives.WriteUInt16BigEndian(framed.AsSpan(0, 2), (ushort)resp.Length);
                resp.CopyTo(framed, 2);
                await clientStream.WriteAsync(framed, idleCts.Token).ConfigureAwait(false);
                await clientStream.FlushAsync(idleCts.Token).ConfigureAwait(false);
            }
            catch (EndOfStreamException)
            {
                break;
            }
            catch (OperationCanceledException) when (!serverCt.IsCancellationRequested)
            {
                break;
            }
        }
    }

    private static async Task<(int BufferedLen, string? Domain, bool Eof)> SniffTcpFirstPacketAsync(
        NetworkStream clientStream,
        byte[] buffer,
        SnifferSettings settings,
        CancellationToken serverCt)
    {
        int totalRead = 0;
        using var sniffTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(serverCt);
        sniffTimeoutCts.CancelAfter(settings.SnifferTimeoutMs);

        while (totalRead < MaxSniffBufferBytes)
        {
            int n;
            try
            {
                n = await clientStream.ReadAsync(
                    buffer.AsMemory(totalRead, MaxSniffBufferBytes - totalRead),
                    sniffTimeoutCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!serverCt.IsCancellationRequested)
            {
                // Sniff 超时（例如服务端先发 banner 的协议如 SSH/SMTP）：立即回退原始 IP
                return (totalRead, null, false);
            }

            if (n == 0)
            {
                return (totalRead, null, true);
            }

            totalRead += n;
            ReadOnlySpan<byte> span = buffer.AsSpan(0, totalRead);

            bool anyNeedMore = false;

            if (settings.SnifferTls)
            {
                SniffResult tlsRes = TlsSniffer.Sniff(span);
                if (tlsRes.Status == SniffStatus.Matched)
                {
                    return (totalRead, tlsRes.Domain, false);
                }
                if (tlsRes.Status == SniffStatus.NeedMoreData)
                {
                    anyNeedMore = true;
                }
            }

            if (settings.SnifferHttp)
            {
                SniffResult httpRes = HttpSniffer.Sniff(span);
                if (httpRes.Status == SniffStatus.Matched)
                {
                    return (totalRead, httpRes.Domain, false);
                }
                if (httpRes.Status == SniffStatus.NeedMoreData)
                {
                    anyNeedMore = true;
                }
            }

            if (!anyNeedMore)
            {
                // 所有启用的嗅探器均确定不匹配：零延迟立即回退直连
                return (totalRead, null, false);
            }
        }

        return (totalRead, null, false);
    }

    private static Task<(Socket? Socket, byte ErrorReply, bool ResolvedAny)> ConnectViaResolverAsync(
        UserContext user,
        string domain,
        ushort port,
        SnifferSettings settings,
        CancellationToken serverCt)
    {
        DnsResolutionHandle handle = user.Resolver.StartResolve(domain);
        if (handle.IsCached)
        {
            IPAddress[] cachedIps = handle.CachedAddresses!;
            if (cachedIps.Length == 0)
            {
                return Task.FromResult<(Socket?, byte, bool)>((null, Socks5Constants.ReplyHostUnreachable, false));
            }

            return ConnectCachedAsync(cachedIps, port, settings, serverCt);
        }

        return HappyEyeballsConnector.ConnectWithDnsAsync(
            handle.IPv4Task,
            handle.IPv6Task,
            port,
            settings.ConnectTimeoutMs,
            settings.HappyEyeballsDelayMs,
            serverCt);

        static async Task<(Socket? Socket, byte ErrorReply, bool ResolvedAny)> ConnectCachedAsync(
            IPAddress[] ips,
            ushort targetPort,
            SnifferSettings s,
            CancellationToken ct)
        {
            (Socket? sock, byte reply) = await HappyEyeballsConnector.ConnectAsync(
                ips, targetPort, s.ConnectTimeoutMs, s.HappyEyeballsDelayMs, ct).ConfigureAwait(false);
            return (sock, reply, true);
        }
    }

    private static async Task RelayTcpAsync(
        Socket clientSocket,
        Socket targetSocket,
        ReadOnlyMemory<byte> initialPayload,
        CancellationToken ct)
    {
        if (!initialPayload.IsEmpty)
        {
            await SendAllAsync(targetSocket, initialPayload, ct).ConfigureAwait(false);
        }

        Task c2t = CopyHalfDuplexAsync(clientSocket, targetSocket, ct);
        Task t2c = CopyHalfDuplexAsync(targetSocket, clientSocket, ct);
        await Task.WhenAll(c2t, t2c).ConfigureAwait(false);
    }

    private static async Task CopyHalfDuplexAsync(Socket src, Socket dst, CancellationToken ct)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(RelayBufferSize);
        try
        {
            while (true)
            {
                int n = await src.ReceiveAsync(buffer, SocketFlags.None, ct).ConfigureAwait(false);
                if (n <= 0)
                {
                    try
                    {
                        dst.Shutdown(SocketShutdown.Send);
                    }
                    catch
                    {
                        // 忽略半关闭异常
                    }
                    break;
                }

                await SendAllAsync(dst, buffer.AsMemory(0, n), ct).ConfigureAwait(false);
            }
        }
        catch
        {
            // 对端中断时优雅结束另一半链路
            try
            {
                dst.Shutdown(SocketShutdown.Both);
            }
            catch
            {
                // 忽略
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async ValueTask SendAllAsync(Socket socket, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        int sent = 0;
        while (sent < data.Length)
        {
            int n = await socket.SendAsync(data[sent..], SocketFlags.None, ct).ConfigureAwait(false);
            if (n <= 0)
            {
                throw new SocketException((int)SocketError.ConnectionReset);
            }
            sent += n;
        }
    }
}
