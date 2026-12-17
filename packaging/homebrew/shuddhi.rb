cask "shuddhi" do
  version "0.3.0"
  sha256 "6be272b6e6df951aa4fbe3d295e7bc2ace313b28fdffa21286bff1b62d1b6e91"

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
