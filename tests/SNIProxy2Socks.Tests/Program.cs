namespace SNIProxy2Socks.Tests;

internal static class Program
{
    private static async Task<int> Main()
    {
        var failures = new List<string>();

        RunSync("单元测试 (配置、DNS编解码/缓存、HTTP/TLS/QUIC Sniffer & RFC 9001 向量)", UnitTests.RunAll, failures);
        await RunAsync("端到端集成测试 (多用户单端口鉴权、DoT/DoH/UDP/TCP DNS、HTTP/TLS/QUIC 路由)", IntegrationTests.RunAllAsync, failures);

        if (failures.Count > 0)
        {
            Console.Error.WriteLine($"测试完成，存在 {failures.Count} 项失败:");
            foreach (string f in failures)
            {
                Console.Error.WriteLine($"  - {f}");
            }
            return 1;
        }

        Console.WriteLine("全部测试通过！");
        return 0;
    }

    private static void RunSync(string name, Action action, List<string> failures)
    {
        try
        {
            action();
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] {name}: {ex}");
            failures.Add(name);
        }
    }

    private static async Task RunAsync(string name, Func<Task> action, List<string> failures)
    {
        try
        {
            await action().ConfigureAwait(false);
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[FAIL] {name}: {ex}");
            failures.Add(name);
        }
    }
}
