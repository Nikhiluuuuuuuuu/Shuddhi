using System.Diagnostics;
using System.Text.Json;
using System.Windows;
using Wox.Plugin;

namespace Community.PowerToys.Run.Plugin.Shuddhi;

public class Main : IPlugin
{
    public string Name => "Shuddhi";
    public string Description => "Strip URL trackers and unwrap redirect wrappers via `shuddhi clean`";

    public void Init(PluginInitContext context) { }

    public List<Result> Query(Query query)
    {
        var input = query.Search?.Trim();
        if (string.IsNullOrWhiteSpace(input) || !input.Contains("://"))
        {
            return new List<Result>
            {
                new Result { Title = "Paste any HTTP/HTTPS URL after `sh `", SubTitle = "Cleans trackers offline using `shuddhi`" }
            };
        }

        var psi = new ProcessStartInfo("shuddhi", $"clean --offline \"{input}\"")
        {
            RedirectStandardOutput = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        using var proc = Process.Start(psi);
        var cleaned = proc?.StandardOutput.ReadToEnd()?.Trim() ?? input;
        proc?.WaitForExit(3000);

        return new List<Result>
        {
            new Result
            {
                Title = cleaned,
                SubTitle = "Enter to copy clean URL to clipboard",
                Action = _ => { Clipboard.SetText(cleaned); return true; }
            }
        };
    }
}
