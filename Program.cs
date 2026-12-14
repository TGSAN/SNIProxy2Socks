using System.Net.Sockets;
using System.Runtime.InteropServices;
using SNIProxy2Socks.Config;
using SNIProxy2Socks.Logging;
using SNIProxy2Socks.Socks5;

namespace SNIProxy2Socks;

internal static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (!TryParseArgs(args, out string? configPath, out LogLevel? cliLogLevel, out bool showHelp, out string? argError))
        {
            if (!string.IsNullOrEmpty(argError))
            {
                Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} ERR {argError}");
            }
            else
            {
                PrintUsage();
            }
            return 1;
        }

        if (showHelp)
        {
            PrintUsage();
            return 0;
        }

        LogLevel preConfigLevel = cliLogLevel ?? LogLevel.Info;
        string resolvedPath = ResolveConfigPath(configPath);
        if (!File.Exists(resolvedPath))
        {
            if (preConfigLevel <= LogLevel.Error)
            {
                Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} ERR config not found: {resolvedPath}");
                Console.Error.WriteLine("Run 'SNIProxy2Socks --help' for usage.");
            }
            return 1;
        }

        var configWarnings = new List<string>();
        ValidatedConfig config;
        try
        {
            config = ConfigLoader.LoadFromFile(resolvedPath, configWarnings.Add);
        }
        catch (Exception ex)
        {
            if (preConfigLevel <= LogLevel.Error)
            {
                Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} ERR config load failed: {ex.Message}");
            }
            return 1;
        }

        LogLevel effectiveLevel = cliLogLevel ?? config.LogLevel;
        if (effectiveLevel <= LogLevel.Warn)
        {
            foreach (string warning in configWarnings)
            {
                Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} WARN {warning}");
            }
        }

        using var shutdownCts = new CancellationTokenSource();
        void TryCancel()
        {
            try { shutdownCts.Cancel(); }
            catch (ObjectDisposedException) { }
        }

        var signalRegs = new List<PosixSignalRegistration>(3);
        bool sigIntRegistered = false;

        foreach (PosixSignal signal in new[] { PosixSignal.SIGINT, PosixSignal.SIGTERM, PosixSignal.SIGQUIT })
        {
            try
            {
                signalRegs.Add(PosixSignalRegistration.Create(signal, ctx =>
                {
                    ctx.Cancel = true;
                    TryCancel();
                }));
                if (signal == PosixSignal.SIGINT)
                {
                    sigIntRegistered = true;
                }
            }
            catch (PlatformNotSupportedException)
            {
                // 平台不支持该信号
            }
        }

        if (!sigIntRegistered)
        {
            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                TryCancel();
            };
        }

        try
        {
            await using var logger = new AsyncLogger(effectiveLevel);

            Socks5Server server;
            try
            {
                server = new Socks5Server(config, logger.Log, logLevelOverride: effectiveLevel);
            }
            catch (SocketException ex)
            {
                if (effectiveLevel <= LogLevel.Error)
                {
                    Console.Error.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} ERR bind {config.ListenAddress}:{config.Port}: {ex.Message}");
                }
                return 1;
            }

            await using (server)
            {
                server.Start();

                if (effectiveLevel <= LogLevel.Error)
                {
                    var sniffList = new List<string>(3);
                    if (config.Settings.SnifferHttp) sniffList.Add("http");
                    if (config.Settings.SnifferTls) sniffList.Add("tls");
                    if (config.Settings.SnifferQuic) sniffList.Add("quic");
                    string sniffSummary = sniffList.Count == 0 ? "off" : string.Join(",", sniffList);
                    string usersSummary = string.Join(", ", config.Rules.Select(r => $"{r.Key}({r.Value.DnsUpstreams.Count})"));
                    Console.WriteLine(
                        $"{DateTimeOffset.Now:HH:mm:ss} listen={config.ListenAddress}:{server.ListenPort} " +
                        $"users=[{usersSummary}] cache={config.Settings.CacheSize} sniff={sniffSummary} " +
                        $"hijack={(config.Settings.DnsHijack ? "on" : "off")} " +
                        $"fallback={(config.Settings.DnsFallbackSystem ? "on" : "off")} " +
                        $"log={LogLevelParser.ToConfigString(effectiveLevel)}");
                }

                try
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, shutdownCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    // 正常退出信号
                }

                if (effectiveLevel <= LogLevel.Error)
                {
                    Console.WriteLine($"{DateTimeOffset.Now:HH:mm:ss} shutting down");
                }
            }

            return 0;
        }
        finally
        {
            foreach (PosixSignalRegistration reg in signalRegs)
            {
                reg.Dispose();
            }
        }
    }

    private static bool TryParseArgs(
        string[] args,
        out string? configPath,
        out LogLevel? logLevel,
        out bool showHelp,
        out string? error)
    {
        configPath = null;
        logLevel = null;
        showHelp = false;
        error = null;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (arg is "-h" or "--help")
            {
                showHelp = true;
                return true;
            }

            if (arg is "-c" or "--config")
            {
                if (i + 1 >= args.Length)
                {
                    return false;
                }
                configPath = args[++i];
                continue;
            }

            if (arg is "-l" or "--log-level")
            {
                if (i + 1 >= args.Length)
                {
                    error = "missing value for --log-level";
                    return false;
                }
                string rawLevel = args[++i];
                if (!LogLevelParser.TryParse(rawLevel, out LogLevel parsed))
                {
                    error = $"invalid log level '{rawLevel}' (expected: debug|info|warn|error|silent)";
                    return false;
                }
                logLevel = parsed;
                continue;
            }

            if (arg.StartsWith('-'))
            {
                error = $"unknown option: {arg}";
                return false;
            }

            configPath ??= arg;
        }

        return true;
    }

    private static string ResolveConfigPath(string? specifiedPath)
    {
        if (!string.IsNullOrWhiteSpace(specifiedPath))
        {
            return Path.GetFullPath(specifiedPath);
        }

        string cwdPath = Path.GetFullPath("config.json");
        if (File.Exists(cwdPath))
        {
            return cwdPath;
        }

        string baseDirPath = Path.Combine(AppContext.BaseDirectory, "config.json");
        return File.Exists(baseDirPath) ? baseDirPath : cwdPath;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("Usage: SNIProxy2Socks [-c|--config <path>] [-l|--log-level <level>]");
        Console.WriteLine("Options:");
        Console.WriteLine("  -c, --config <path>     Path to config file (default: ./config.json)");
        Console.WriteLine("  -l, --log-level <level> Log level: debug|info|warn|error|silent");
        Console.WriteLine("  -h, --help              Show help");
    }
}
