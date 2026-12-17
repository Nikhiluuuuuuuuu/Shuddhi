import { Clipboard, showHUD } from "@raycast/api";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const execFileAsync = promisify(execFile);

export default async function Command() {
  const raw = await Clipboard.readText();
  if (!raw || !raw.includes("://")) {
    await showHUD("Clipboard does not contain an HTTP/HTTPS URL");
    return;
  }
  const { stdout } = await execFileAsync("shuddhi", ["clean", "--offline", "--json", raw]);
  const res = JSON.parse(stdout);
  if (res.changed) {
    await Clipboard.copy(res.cleaned_text);
    await showHUD(`Shuddhi cleaned ${res.total_params_removed} tracker(s)`);
  } else {
    await showHUD("URL is already clean");
  }
}
