using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace SNIProxy2Socks.Dns;

public enum DnsRecordType : ushort
{
    A = 1,
    CNAME = 5,
    AAAA = 28,
    OPT = 41
}

public readonly record struct DnsParsedResponse(
    bool Success,
    bool Truncated,
    byte RCode,
    IReadOnlyList<IPAddress> Addresses,
    uint MinTtlSeconds);

/// <summary>
/// RFC 1035 / RFC 6891 DNS 报文编解码器。
/// </summary>
public static class DnsMessage
{
    public static byte[] BuildQuery(string domain, DnsRecordType qtype, ushort txId, bool includeEdns0 = true)
    {
        string normalized = domain.Trim().TrimEnd('.');
        byte[] asciiDomain = Encoding.ASCII.GetBytes(normalized);

        // 估算最大长度: 12(Header) + (asciiDomain.Length + 2)(QNAME) + 4(QTYPE+QCLASS) + 11(OPT)
        byte[] buffer = new byte[12 + asciiDomain.Length + 2 + 4 + (includeEdns0 ? 11 : 0)];
        Span<byte> span = buffer;

        BinaryPrimitives.WriteUInt16BigEndian(span[..2], txId);
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(2, 2), 0x0100); // RD=1
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(4, 2), 1);      // QDCOUNT=1
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(6, 2), 0);      // ANCOUNT=0
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(8, 2), 0);      // NSCOUNT=0
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(10, 2), (ushort)(includeEdns0 ? 1 : 0)); // ARCOUNT

        int pos = 12;
        int labelStart = 0;
        for (int i = 0; i <= asciiDomain.Length; i++)
        {
            if (i == asciiDomain.Length || asciiDomain[i] == (byte)'.')
            {
                int labelLen = i - labelStart;
                if (labelLen > 0)
                {
                    if (labelLen > 63)
                    {
                        throw new ArgumentException($"domain label too long: {domain}", nameof(domain));
                    }

                    span[pos++] = (byte)labelLen;
                    asciiDomain.AsSpan(labelStart, labelLen).CopyTo(span.Slice(pos, labelLen));
                    pos += labelLen;
                }
                labelStart = i + 1;
            }
        }
        span[pos++] = 0x00; // Root label

        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(pos, 2), (ushort)qtype);
        pos += 2;
        BinaryPrimitives.WriteUInt16BigEndian(span.Slice(pos, 2), 1); // IN
        pos += 2;

        if (includeEdns0)
        {
            span[pos++] = 0x00; // Root
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(pos, 2), (ushort)DnsRecordType.OPT);
            pos += 2;
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(pos, 2), 4096); // UDP payload size
            pos += 2;
            BinaryPrimitives.WriteUInt32BigEndian(span.Slice(pos, 4), 0); // Extended RCODE & flags
            pos += 4;
            BinaryPrimitives.WriteUInt16BigEndian(span.Slice(pos, 2), 0); // RDLEN
            pos += 2;
        }

        return pos == buffer.Length ? buffer : buffer[..pos];
    }

    public static DnsParsedResponse ParseResponse(ReadOnlySpan<byte> data, ushort expectedTxId, bool validateTxId = true)
    {
        if (data.Length < 12)
        {
            return new DnsParsedResponse(false, false, 0, Array.Empty<IPAddress>(), 0);
        }

        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(data[..2]);
        if (validateTxId && txId != expectedTxId)
        {
            return new DnsParsedResponse(false, false, 0, Array.Empty<IPAddress>(), 0);
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2));
        bool isResponse = (flags & 0x8000) != 0;
        if (!isResponse)
        {
            return new DnsParsedResponse(false, false, 0, Array.Empty<IPAddress>(), 0);
        }

        bool truncated = (flags & 0x0200) != 0;
        byte rcode = (byte)(flags & 0x0F);
        if (rcode != 0)
        {
            return new DnsParsedResponse(false, truncated, rcode, Array.Empty<IPAddress>(), 0);
        }

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(6, 2));

        int pos = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TrySkipName(data, ref pos) || pos + 4 > data.Length)
            {
                return new DnsParsedResponse(false, truncated, rcode, Array.Empty<IPAddress>(), 0);
            }
            pos += 4; // QTYPE + QCLASS
        }

        var addresses = new List<IPAddress>();
        uint minTtl = uint.MaxValue;

        for (int i = 0; i < anCount; i++)
        {
            if (!TrySkipName(data, ref pos) || pos + 10 > data.Length)
            {
                break;
            }

            ushort rType = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
            ushort rClass = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 2, 2));
            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(pos + 4, 4));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 8, 2));
            pos += 10;

            if (pos + rdLen > data.Length)
            {
                break;
            }

            if (rClass == 1) // IN
            {
                if (rType == (ushort)DnsRecordType.A && rdLen == 4)
                {
                    addresses.Add(new IPAddress(data.Slice(pos, 4)));
                    if (ttl < minTtl) minTtl = ttl;
                }
                else if (rType == (ushort)DnsRecordType.AAAA && rdLen == 16)
                {
                    addresses.Add(new IPAddress(data.Slice(pos, 16)));
                    if (ttl < minTtl) minTtl = ttl;
                }
                else if (rType == (ushort)DnsRecordType.CNAME)
                {
                    if (ttl < minTtl) minTtl = ttl;
                }
            }

            pos += rdLen;
        }

        if (minTtl == uint.MaxValue)
        {
            minTtl = 0;
        }

        return new DnsParsedResponse(addresses.Count > 0, truncated, rcode, addresses, minTtl);
    }

    public static bool LooksLikeQuery(ReadOnlySpan<byte> data)
    {
        if (data.Length < 12)
        {
            return false;
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(2, 2));
        bool isQuery = (flags & 0x8000) == 0;
        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(4, 2));
        return isQuery && qdCount >= 1;
    }

    public static bool TryParseQueryQuestion(
        ReadOnlySpan<byte> data,
        out ushort txId,
        out string qname,
        out ushort qtype,
        out ushort qclass)
    {
        txId = 0;
        qname = string.Empty;
        qtype = 0;
        qclass = 0;

        if (!LooksLikeQuery(data))
        {
            return false;
        }

        txId = BinaryPrimitives.ReadUInt16BigEndian(data[..2]);
        int pos = 12;
        if (!TryReadName(data, ref pos, out qname) || pos + 4 > data.Length)
        {
            return false;
        }

        qtype = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos, 2));
        qclass = BinaryPrimitives.ReadUInt16BigEndian(data.Slice(pos + 2, 2));
        return true;
    }

    public static bool TryExtractMinAnswerTtl(
        ReadOnlySpan<byte> response,
        out uint minTtl,
        out byte rcode,
        out bool truncated)
    {
        minTtl = 0;
        rcode = 0;
        truncated = false;

        if (response.Length < 12)
        {
            return false;
        }

        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(2, 2));
        bool isResponse = (flags & 0x8000) != 0;
        if (!isResponse)
        {
            return false;
        }

        truncated = (flags & 0x0200) != 0;
        rcode = (byte)(flags & 0x0F);

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(4, 2));
        ushort anCount = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(6, 2));

        int pos = 12;
        for (int i = 0; i < qdCount; i++)
        {
            if (!TrySkipName(response, ref pos) || pos + 4 > response.Length)
            {
                return false;
            }
            pos += 4;
        }

        uint bestTtl = uint.MaxValue;
        for (int i = 0; i < anCount; i++)
        {
            if (!TrySkipName(response, ref pos) || pos + 10 > response.Length)
            {
                break;
            }

            uint ttl = BinaryPrimitives.ReadUInt32BigEndian(response.Slice(pos + 4, 4));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(pos + 8, 2));
            pos += 10;
            if (pos + rdLen > response.Length)
            {
                break;
            }

            if (ttl < bestTtl)
            {
                bestTtl = ttl;
            }
            pos += rdLen;
        }

        minTtl = bestTtl == uint.MaxValue ? 0 : bestTtl;
        return true;
    }

    public static byte[] BuildServFail(ReadOnlySpan<byte> query)
    {
        if (query.Length < 12)
        {
            byte[] minimal = new byte[12];
            BinaryPrimitives.WriteUInt16BigEndian(minimal.AsSpan(2, 2), 0x8002); // QR=1, SERVFAIL
            return minimal;
        }

        ushort txId = BinaryPrimitives.ReadUInt16BigEndian(query[..2]);
        ushort reqFlags = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(2, 2));
        ushort rdBit = (ushort)(reqFlags & 0x0100);
        ushort respFlags = (ushort)(0x8080 | rdBit | 0x0002); // QR=1, RA=1, preserve RD, RCODE=2 (SERVFAIL)

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(query.Slice(4, 2));
        int pos = 12;
        bool validQuestions = qdCount > 0;
        for (int i = 0; i < qdCount && validQuestions; i++)
        {
            if (!TrySkipName(query, ref pos) || pos + 4 > query.Length)
            {
                validQuestions = false;
                break;
            }
            pos += 4;
        }

        int totalLen = validQuestions ? pos : 12;
        byte[] resp = new byte[totalLen];
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(0, 2), txId);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), validQuestions ? qdCount : (ushort)0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(10, 2), 0);

        if (validQuestions && totalLen > 12)
        {
            query[12..totalLen].CopyTo(resp.AsSpan(12));
        }

        return resp;
    }

    private static bool TryReadName(ReadOnlySpan<byte> data, ref int pos, out string name)
    {
        name = string.Empty;
        var sb = new StringBuilder();
        int current = pos;
        int jumps = 0;
        bool jumped = false;

        while (true)
        {
            if (current >= data.Length)
            {
                return false;
            }

            byte len = data[current];
            if (len == 0)
            {
                if (!jumped)
                {
                    pos = current + 1;
                }
                name = sb.ToString().ToLowerInvariant();
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= data.Length)
                {
                    return false;
                }

                int pointer = ((len & 0x3F) << 8) | data[current + 1];
                if (pointer >= data.Length || ++jumps > 16)
                {
                    return false;
                }

                if (!jumped)
                {
                    pos = current + 2;
                    jumped = true;
                }
                current = pointer;
                continue;
            }

            if ((len & 0xC0) != 0 || current + 1 + len > data.Length)
            {
                return false;
            }

            if (sb.Length > 0)
            {
                sb.Append('.');
            }
            sb.Append(Encoding.ASCII.GetString(data.Slice(current + 1, len)));
            current += 1 + len;
        }
    }

    internal static bool TrySkipName(ReadOnlySpan<byte> data, ref int pos)
    {
        int current = pos;
        int jumps = 0;
        bool jumped = false;

        while (true)
        {
            if (current >= data.Length)
            {
                return false;
            }

            byte len = data[current];
            if (len == 0)
            {
                if (!jumped)
                {
                    pos = current + 1;
                }
                return true;
            }

            if ((len & 0xC0) == 0xC0)
            {
                if (current + 1 >= data.Length)
                {
                    return false;
                }

                int pointer = ((len & 0x3F) << 8) | data[current + 1];
                if (pointer >= data.Length || ++jumps > 16)
                {
                    return false;
                }

                if (!jumped)
                {
                    pos = current + 2;
                    jumped = true;
                }

                current = pointer;
                continue;
            }

            if ((len & 0xC0) != 0)
            {
                return false;
            }

            current += 1 + len;
            if (current > data.Length)
            {
                return false;
            }
        }
    }
}
