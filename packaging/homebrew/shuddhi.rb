cask "shuddhi" do
  version "0.4.1"
  sha256 "c565a345c4eb8bff2aca7121b82207a7a782716a3aa99d03bce5e61cb63054c3"

  url "https://github.com/Nikhiluuuuuuuuu/shuddhi/releases/download/v#{version}/Shuddhi-Setup-#{version}-macos-universal.pkg"
  name "Shuddhi"
  desc "Zero-config intelligent URL purifier & menu bar clipboard privacy agent"
  homepage "https://github.com/Nikhiluuuuuuuuu/shuddhi"

  depends_on macos: ">= :ventura"

  pkg "Shuddhi-Setup-#{version}-macos-universal.pkg"

  uninstall launchctl: "dev.shuddhi.agent",
            pkgutil:   "dev.shuddhi.pkg",
            delete:    "/Applications/Shuddhi.app"

  zap trash: [
    "~/Library/Application Support/shuddhi",
  ]
end
