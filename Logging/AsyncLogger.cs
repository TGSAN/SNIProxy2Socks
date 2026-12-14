using System.Threading.Channels;

namespace SNIProxy2Socks.Logging;

public enum LogLevel
{
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
    Silent = 4
}

public static class LogLevelParser
{
    public static bool TryParse(string? raw, out LogLevel level)
    {
        level = LogLevel.Info;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        switch (raw.Trim().ToLowerInvariant())
        {
            case "debug":
            case "dbg":
                level = LogLevel.Debug;
                return true;
            case "info":
                level = LogLevel.Info;
                return true;
            case "warn":
            case "warning":
                level = LogLevel.Warn;
                return true;
            case "error":
            case "err":
                level = LogLevel.Error;
                return true;
            case "silent":
            case "off":
            case "none":
                level = LogLevel.Silent;
                return true;
            default:
                return false;
        }
    }

    public static string ToConfigString(LogLevel level) => level switch
    {
        LogLevel.Debug => "debug",
        LogLevel.Info => "info",
        LogLevel.Warn => "warn",
        LogLevel.Error => "error",
        LogLevel.Silent => "silent",
        _ => "info"
    };

    public static string ToTag(LogLevel level) => level switch
    {
        LogLevel.Debug => "DBG",
        LogLevel.Info => "INFO",
        LogLevel.Warn => "WARN",
        LogLevel.Error => "ERR",
        _ => "INFO"
    };

    public static LogLevel InferLevelFromPrefix(string msg)
    {
        if (msg.StartsWith("DBG ", StringComparison.Ordinal)) return LogLevel.Debug;
        if (msg.StartsWith("INFO ", StringComparison.Ordinal)) return LogLevel.Info;
        if (msg.StartsWith("WARN ", StringComparison.Ordinal)) return LogLevel.Warn;
        if (msg.StartsWith("ERR ", StringComparison.Ordinal)) return LogLevel.Error;
        return LogLevel.Info;
    }
}

/// <summary>
/// 轻量级分级日志包装器：在组装字符串前先判断 IsEnabled，避免热路径额外分配。
/// </summary>
internal sealed class ServerLogger(LogLevel minLevel, Action<string> sink)
{
    private readonly LogLevel _minLevel = minLevel;
    private readonly Action<string> _sink = sink;

    public LogLevel MinLevel => _minLevel;

    public bool IsEnabled(LogLevel level) => level >= _minLevel && _minLevel < LogLevel.Silent;

    public void Debug(string msg)
    {
        if (IsEnabled(LogLevel.Debug))
        {
            _sink($"DBG {msg}");
        }
    }

    public void Info(string msg)
    {
        if (IsEnabled(LogLevel.Info))
        {
            _sink($"INFO {msg}");
        }
    }

    public void Warn(string msg)
    {
        if (IsEnabled(LogLevel.Warn))
        {
            _sink($"WARN {msg}");
        }
    }

    public void Error(string msg)
    {
        if (IsEnabled(LogLevel.Error))
        {
            _sink($"ERR {msg}");
        }
    }

    public void LogRaw(string msg)
    {
        if (IsEnabled(LogLevelParser.InferLevelFromPrefix(msg)))
        {
            _sink(msg);
        }
    }
}

/// <summary>
/// 非阻塞有界异步控制台日志器，防止运行期日志刷屏阻塞代理收发循环。
/// </summary>
internal sealed class AsyncLogger : IAsyncDisposable
{
    private readonly LogLevel _minLevel;
    private readonly Channel<string> _channel = Channel.CreateBounded<string>(
        new BoundedChannelOptions(8192)
        {
            FullMode = BoundedChannelFullMode.DropWrite,
            SingleReader = true
        });
    private readonly Task _drainTask;

    public AsyncLogger(LogLevel minLevel = LogLevel.Info)
    {
        _minLevel = minLevel;
        _drainTask = Task.Run(DrainAsync);
    }

    public bool IsEnabled(LogLevel level) => level >= _minLevel && _minLevel < LogLevel.Silent;

    public void Log(LogLevel level, string msg)
    {
        if (!IsEnabled(level))
        {
            return;
        }

        WriteLineInternal($"{DateTimeOffset.Now:HH:mm:ss} {LogLevelParser.ToTag(level)} {msg}");
    }

    public void Log(string msg)
    {
        if (!IsEnabled(LogLevelParser.InferLevelFromPrefix(msg)))
        {
            return;
        }

        WriteLineInternal($"{DateTimeOffset.Now:HH:mm:ss} {msg}");
    }

    private void WriteLineInternal(string formattedLine)
    {
        try
        {
            _channel.Writer.TryWrite(formattedLine);
        }
        catch
        {
            // 忽略写入异常，永不阻塞或抛给调用方
        }
    }

    private async Task DrainAsync()
    {
        try
        {
            await foreach (string line in _channel.Reader.ReadAllAsync().ConfigureAwait(false))
            {
                try
                {
                    Console.Out.WriteLine(line);
                }
                catch
                {
                    // 忽略标准输出 IO 异常
                }
            }
        }
        catch
        {
            // 通道关闭异常忽略
        }
    }

    public async ValueTask DisposeAsync()
    {
        _channel.Writer.TryComplete();
        try
        {
            await _drainTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch
        {
            // 超时或异常忽略
        }
    }
}
