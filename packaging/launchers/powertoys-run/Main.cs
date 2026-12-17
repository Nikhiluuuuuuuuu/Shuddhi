using System.Diagnostics;
using System.Windows;
using Wox.Plugin;

namespace Community.PowerToys.Run.Plugin.Shuddhi;

public class Main : IPlugin
{
    public string Name => "Shuddhi";
    public string Description => "Automatically purify clipboard or typed URLs via `shuddhi clean`";

    public void Init(PluginInitContext context) { }

    public List<Result> Query(Query query)
    {
        var input = query.Search?.Trim();
        if (string.IsNullOrWhiteSpace(input))
        {
            input = TryReadClipboardText();
        }
        if (string.IsNullOrWhiteSpace(input) || !input.Contains("://"))
        {
            return new List<Result>
            {
                new Result
                {
                    Title = "Copy any link or type `sh <url>`",
                    SubTitle = "Automatically cleans trackers offline using `shuddhi`"
                }
            };
        }

        var psi = new ProcessStartInfo("shuddhi")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add("clean");
        psi.ArgumentList.Add("--offline");
        psi.ArgumentList.Add(input);

        using var proc = Process.Start(psi);
        var cleaned = proc?.StandardOutput.ReadToEnd()?.Trim() ?? input;
        proc?.WaitForExit(3000);

        return new List<Result>
        {
            new Result
            {
                Title = cleaned,
                SubTitle = cleaned != input
                    ? "Enter to replace clipboard with clean URL"
                    : "Already clean — Enter to copy URL",
                Action = _ => { Clipboard.SetText(cleaned); return true; }
            }
        };
    }

    private static string? TryReadClipboardText()
    {
        try
        {
            return Clipboard.ContainsText() ? Clipboard.GetText()?.Trim() : null;
        }
        catch
        {
            return null;
        }
    }
}
