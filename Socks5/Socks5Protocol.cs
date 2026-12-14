using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using SNIProxy2Socks.Dns;
using SNIProxy2Socks.Sniffer;

namespace SNIProxy2Socks.Socks5;

/// <summary>
/// 已鉴权用户的运行时上下文。
/// </summary>
public sealed class UserContext(string userName, string password, UserDnsResolver resolver)
{
    public string UserName { get; } = userName;
    public byte[] PasswordBytes { get; } = Encoding.UTF8.GetBytes(password);
    public UserDnsResolver Resolver { get; } = resolver;
}

/// <summary>
/// SOCKS5 地址结构（同时支持 TCP 请求与 UDP 报文头）。
/// </summary>
public readonly record struct Socks5Address(
    byte Atyp,
    string? Domain,
    IPAddress? IpAddress,
    ushort Port)
{
    public bool HasRedirHost => Atyp == Socks5Constants.AtypDomain && !string.IsNullOrEmpty(Domain);

    public int GetEncodedLength()
    {
        return Atyp switch
        {
            Socks5Constants.AtypIPv4 => 1 + 4 + 2,
            Socks5Constants.AtypIPv6 => 1 + 16 + 2,
            Socks5Constants.AtypDomain => 1 + 1 + Encoding.ASCII.GetByteCount(Domain ?? string.Empty) + 2,
            _ => throw new InvalidOperationException($"invalid ATYP: 0x{Atyp:x2}")
        };
    }

    public int WriteTo(Span<byte> dest)
    {
        dest[0] = Atyp;
        int pos = 1;
        switch (Atyp)
        {
            case Socks5Constants.AtypIPv4:
                IpAddress!.TryWriteBytes(dest.Slice(pos, 4), out _);
                pos += 4;
                break;
            case Socks5Constants.AtypIPv6:
                IpAddress!.TryWriteBytes(dest.Slice(pos, 16), out _);
                pos += 16;
                break;
            case Socks5Constants.AtypDomain:
                byte[] domainBytes = Encoding.ASCII.GetBytes(Domain ?? string.Empty);
                dest[pos++] = (byte)domainBytes.Length;
                domainBytes.CopyTo(dest.Slice(pos, domainBytes.Length));
                pos += domainBytes.Length;
                break;
            default:
                throw new InvalidOperationException($"invalid ATYP: 0x{Atyp:x2}");
        }

        BinaryPrimitives.WriteUInt16BigEndian(dest.Slice(pos, 2), Port);
        return pos + 2;
    }

    public static Socks5Address FromIpEndPoint(IPEndPoint endPoint)
    {
        IPAddress ip = Socks5Constants.NormalizeAddress(endPoint.Address);
        byte atyp = ip.AddressFamily == AddressFamily.InterNetworkV6
            ? Socks5Constants.AtypIPv6
            : Socks5Constants.AtypIPv4;
        return new Socks5Address(atyp, null, ip, (ushort)endPoint.Port);
    }

    public override string ToString()
    {
        return Atyp switch
        {
            Socks5Constants.AtypDomain => $"{Domain}:{Port}",
            Socks5Constants.AtypIPv6 => $"[{IpAddress}]:{Port}",
            _ => $"{IpAddress}:{Port}"
        };
    }
}

public static class Socks5Constants
{
    public const byte Version = 0x05;
    public const byte AuthSubnegotiationVersion = 0x01;

    public const byte AuthMethodNoAuth = 0x00;
    public const byte AuthMethodUserPass = 0x02;
    public const byte AuthMethodNoAcceptable = 0xFF;

    public const byte AuthSuccess = 0x00;
    public const byte AuthFailure = 0x01;

    public const byte CmdConnect = 0x01;
    public const byte CmdBind = 0x02;
    public const byte CmdUdpAssociate = 0x03;

    public const byte AtypIPv4 = 0x01;
    public const byte AtypDomain = 0x03;
    public const byte AtypIPv6 = 0x04;

    public const byte ReplySucceeded = 0x00;
    public const byte ReplyGeneralFailure = 0x01;
    public const byte ReplyConnectionNotAllowed = 0x02;
    public const byte ReplyNetworkUnreachable = 0x03;
    public const byte ReplyHostUnreachable = 0x04;
    public const byte ReplyConnectionRefused = 0x05;
    public const byte ReplyTtlExpired = 0x06;
    public const byte ReplyCommandNotSupported = 0x07;
    public const byte ReplyAddressTypeNotSupported = 0x08;

    private const int SioUdpConnReset = -1744830452;

    public static IPAddress NormalizeAddress(IPAddress addr)
    {
        return addr.IsIPv4MappedToIPv6 ? addr.MapToIPv4() : addr;
    }

    public static void DisableUdpConnReset(Socket socket)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            return;
        }

        try
        {
            socket.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
        }
        catch
        {
            // 部分精简或特殊环境可能不支持该 IOControl，安全忽略
        }
    }

    public static async ValueTask<Socks5Address?> ReadAddressAsync(Stream stream, byte atyp, CancellationToken ct)
    {
        switch (atyp)
        {
            case AtypIPv4:
            {
                byte[] buf = new byte[6];
                await stream.ReadExactlyAsync(buf, ct).ConfigureAwait(false);
                var ip = new IPAddress(buf.AsSpan(0, 4));
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(4, 2));
                return new Socks5Address(AtypIPv4, null, ip, port);
            }
            case AtypIPv6:
            {
                byte[] buf = new byte[18];
                await stream.ReadExactlyAsync(buf, ct).ConfigureAwait(false);
                var ip = NormalizeAddress(new IPAddress(buf.AsSpan(0, 16)));
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(16, 2));
                byte realAtyp = ip.AddressFamily == AddressFamily.InterNetwork ? AtypIPv4 : AtypIPv6;
                return new Socks5Address(realAtyp, null, ip, port);
            }
            case AtypDomain:
            {
                byte[] lenBuf = new byte[1];
                await stream.ReadExactlyAsync(lenBuf, ct).ConfigureAwait(false);
                int domainLen = lenBuf[0];
                if (domainLen == 0)
                {
                    return null;
                }

                byte[] buf = new byte[domainLen + 2];
                await stream.ReadExactlyAsync(buf, ct).ConfigureAwait(false);
                string rawHost = Encoding.ASCII.GetString(buf, 0, domainLen);
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(buf.AsSpan(domainLen, 2));

                if (IPAddress.TryParse(rawHost, out IPAddress? parsedIp))
                {
                    parsedIp = NormalizeAddress(parsedIp);
                    byte ipAtyp = parsedIp.AddressFamily == AddressFamily.InterNetworkV6 ? AtypIPv6 : AtypIPv4;
                    return new Socks5Address(ipAtyp, null, parsedIp, port);
                }

                if (DomainValidator.TryNormalizeDomain(rawHost, out string normalized))
                {
                    return new Socks5Address(AtypDomain, normalized, null, port);
                }

                return null;
            }
            default:
                return null;
        }
    }

    public static bool TryParseUdpDatagram(
        ReadOnlySpan<byte> datagram,
        out Socks5Address dstAddr,
        out int payloadOffset)
    {
        dstAddr = default;
        payloadOffset = 0;

        if (datagram.Length < 4)
        {
            return false;
        }

        // RSV (2 bytes) 必须为 0，FRAG (1 byte) != 0 表示分片（本实现不支持分片，按 RFC 1928 丢弃）
        if (datagram[0] != 0 || datagram[1] != 0 || datagram[2] != 0)
        {
            return false;
        }

        byte atyp = datagram[3];
        int pos = 4;

        switch (atyp)
        {
            case AtypIPv4:
            {
                if (datagram.Length < pos + 6)
                {
                    return false;
                }
                var ip = new IPAddress(datagram.Slice(pos, 4));
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(pos + 4, 2));
                payloadOffset = pos + 6;
                dstAddr = new Socks5Address(AtypIPv4, null, ip, port);
                return true;
            }
            case AtypIPv6:
            {
                if (datagram.Length < pos + 18)
                {
                    return false;
                }
                var ip = NormalizeAddress(new IPAddress(datagram.Slice(pos, 16)));
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(pos + 16, 2));
                payloadOffset = pos + 18;
                byte realAtyp = ip.AddressFamily == AddressFamily.InterNetwork ? AtypIPv4 : AtypIPv6;
                dstAddr = new Socks5Address(realAtyp, null, ip, port);
                return true;
            }
            case AtypDomain:
            {
                if (datagram.Length < pos + 1)
                {
                    return false;
                }
                int domainLen = datagram[pos++];
                if (domainLen == 0 || datagram.Length < pos + domainLen + 2)
                {
                    return false;
                }

                string rawHost = Encoding.ASCII.GetString(datagram.Slice(pos, domainLen));
                ushort port = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(pos + domainLen, 2));
                payloadOffset = pos + domainLen + 2;

                if (IPAddress.TryParse(rawHost, out IPAddress? parsedIp))
                {
                    parsedIp = NormalizeAddress(parsedIp);
                    byte ipAtyp = parsedIp.AddressFamily == AddressFamily.InterNetworkV6 ? AtypIPv6 : AtypIPv4;
                    dstAddr = new Socks5Address(ipAtyp, null, parsedIp, port);
                    return true;
                }

                if (!DomainValidator.TryNormalizeDomain(rawHost, out string domain))
                {
                    return false;
                }

                dstAddr = new Socks5Address(AtypDomain, domain, null, port);
                return true;
            }
            default:
                return false;
        }
    }

    public static async ValueTask SendReplyAsync(
        Stream stream,
        byte replyCode,
        Socks5Address bindAddr,
        CancellationToken ct)
    {
        byte[] buf = new byte[3 + bindAddr.GetEncodedLength()];
        buf[0] = Version;
        buf[1] = replyCode;
        buf[2] = 0x00;
        bindAddr.WriteTo(buf.AsSpan(3));
        await stream.WriteAsync(buf, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    public static Socks5Address GetSafeBindAddress(Socket clientSocket, int serverPort)
    {
        if (clientSocket.LocalEndPoint is IPEndPoint localEp)
        {
            IPAddress ip = NormalizeAddress(localEp.Address);
            if (!ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any))
            {
                return Socks5Address.FromIpEndPoint(new IPEndPoint(ip, serverPort));
            }
        }

        bool isV6 = clientSocket.LocalEndPoint is IPEndPoint ep && ep.AddressFamily == AddressFamily.InterNetworkV6;
        IPAddress fallback = isV6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
        return Socks5Address.FromIpEndPoint(new IPEndPoint(fallback, serverPort));
    }

    public static void EnableTcpKeepAlive(Socket socket)
    {
        try
        {
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.KeepAlive, true);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveTime, 60);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveInterval, 15);
            socket.SetSocketOption(SocketOptionLevel.Tcp, SocketOptionName.TcpKeepAliveRetryCount, 4);
        }
        catch
        {
            // 忽略平台或已关闭 Socket 的选项异常
        }
    }
}
