import CryptoKit
import Foundation
import ShuddhiKit
import UIKit

/// Self-update state surfaced cleanly to the bottom update control in `ContentView`.
enum IosUpdateState: Equatable {
    case idle
    case checking
    case upToDate(version: String)
    case downloading(version: String, progress: Double)
    case verifying(version: String)
    case upgradedRules(version: String)
    case readyToInstall(version: String, localFile: URL, installSchemeUrl: URL?)
    case failed(message: String)
}

/// Checks GitHub Releases for newer Shuddhi builds, verifies SHA-256 checksums via `CryptoKit`,
/// caches verified downloads to avoid redundant transfers, and dispatches direct OS install/handoff.
@MainActor
final class ShuddhiUpdater: ObservableObject {
    @Published private(set) var state: IosUpdateState = .idle

    private let releasesUrl = URL(
        string: "https://api.github.com/repos/Nikhiluuuuuuuuu/shuddhi/releases/latest"
    )!

    var currentVersion: String {
        (Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String)
            ?? shuddhiFfiVersion()
    }

    func checkAndUpgrade() {
        switch state {
        case .checking, .downloading, .verifying:
            return
        case .readyToInstall(_, let fileUrl, let schemeUrl):
            launchDirectUpgrade(localFile: fileUrl, schemeUrl: schemeUrl)
            return
        default:
            break
        }

        state = .checking
        Task {
            await performCheckAndUpgrade()
        }
    }

    private func performCheckAndUpgrade() async {
        do {
            var req = URLRequest(url: releasesUrl)
            req.setValue("application/vnd.github+json", forHTTPHeaderField: "Accept")
            req.setValue("shuddhi-ios/\(currentVersion)", forHTTPHeaderField: "User-Agent")
            req.timeoutInterval = 20

            let (data, resp) = try await URLSession.shared.data(for: req)
            guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                state = .failed(message: "Release server unavailable")
                return
            }

            let release = try JSONDecoder().decode(GithubRelease.self, from: data)
            let latestVer = release.tagName.trimmingCharacters(in: CharacterSet(charactersIn: "vV"))

            let shaAsset = release.assets.first {
                $0.name.caseInsensitiveCompare("SHA256SUMS.txt") == .orderedSame
            }
            let sums: [String: String]
            if let shaAsset, let shaUrl = URL(string: shaAsset.browserDownloadUrl) {
                let (sumData, _) = try await URLSession.shared.data(from: shaUrl)
                sums = Self.parseSha256Sums(String(decoding: sumData, as: UTF8.self))
            } else {
                sums = [:]
            }

            // Apply signed rule pack update silently in background whenever published.
            if let packAsset = release.assets.first(where: { $0.name == "rules.shuddhi" }),
               ShuddhiSharedStore.shared.installedPackVersion != latestVer,
               let expectedPackSha = sums[packAsset.name],
               let packUrl = URL(string: packAsset.browserDownloadUrl),
               let groupDir = ShuddhiSharedStore.shared.sharedRulePackDirectory() {
                if let downloadedPack = try? await downloadAndVerifyCached(
                    asset: packAsset,
                    remoteUrl: packUrl,
                    version: latestVer,
                    expectedSha256: expectedPackSha
                ) {
                    try? FileManager.default.createDirectory(at: groupDir, withIntermediateDirectories: true)
                    let targetPack = groupDir.appendingPathComponent("rules.shuddhi")
                    if FileManager.default.fileExists(atPath: targetPack.path) {
                        try? FileManager.default.removeItem(at: targetPack)
                    }
                    try? FileManager.default.copyItem(at: downloadedPack, to: targetPack)
                    ShuddhiSharedStore.shared.installedPackVersion = latestVer
                    if Self.compareSemver(latestVer, currentVersion) <= 0 {
                        state = .upgradedRules(version: latestVer)
                        return
                    }
                }
            }

            guard Self.compareSemver(latestVer, currentVersion) > 0 else {
                state = .upToDate(version: latestVer)
                return
            }

            let ipaAsset = release.assets.first(where: {
                $0.name.lowercased().hasSuffix(".ipa")
            })
            guard let ipaAsset,
                  let ipaRemoteUrl = URL(string: ipaAsset.browserDownloadUrl),
                  let expectedIpaSha = sums[ipaAsset.name] else {
                state = .failed(message: "Release v\(latestVer) missing verified IPA checksum")
                return
            }

            let cachedIpa = try await downloadAndVerifyCached(
                asset: ipaAsset,
                remoteUrl: ipaRemoteUrl,
                version: latestVer,
                expectedSha256: expectedIpaSha
            )

            let otaPlist = release.assets.first(where: { $0.name.lowercased().hasSuffix(".plist") })
            let directSchemeUrl = resolveNativeInstallerScheme(
                otaPlistUrl: otaPlist.flatMap { URL(string: $0.browserDownloadUrl) },
                ipaRemoteUrl: ipaRemoteUrl
            )

            state = .readyToInstall(version: latestVer, localFile: cachedIpa, installSchemeUrl: directSchemeUrl)
            launchDirectUpgrade(localFile: cachedIpa, schemeUrl: directSchemeUrl)
        } catch {
            state = .failed(message: error.localizedDescription)
        }
    }

    private func downloadAndVerifyCached(
        asset: GithubAsset,
        remoteUrl: URL,
        version: String,
        expectedSha256: String
    ) async throws -> URL {
        let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first!
        let versionDir = caches
            .appendingPathComponent("ShuddhiUpdates", isDirectory: true)
            .appendingPathComponent("v\(version)", isDirectory: true)
        try FileManager.default.createDirectory(at: versionDir, withIntermediateDirectories: true)

        let dest = versionDir.appendingPathComponent(asset.name)
        if FileManager.default.fileExists(atPath: dest.path),
           let actual = try? Self.fileSha256Hex(dest),
           actual.caseInsensitiveCompare(expectedSha256) == .orderedSame {
            return dest
        }

        // Prune older cached version directories before fetching a new release.
        let rootUpdates = caches.appendingPathComponent("ShuddhiUpdates", isDirectory: true)
        if let children = try? FileManager.default.contentsOfDirectory(at: rootUpdates, includingPropertiesForKeys: nil) {
            for child in children where child.lastPathComponent != "v\(version)" {
                try? FileManager.default.removeItem(at: child)
            }
        }

        state = .downloading(version: version, progress: 0.1)
        let (tmpUrl, resp) = try await URLSession.shared.download(from: remoteUrl)
        guard let http = resp as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
            throw NSError(domain: "ShuddhiUpdater", code: 2, userInfo: [NSLocalizedDescriptionKey: "Download failed"])
        }

        state = .verifying(version: version)
        let actualSha = try Self.fileSha256Hex(tmpUrl)
        guard actualSha.caseInsensitiveCompare(expectedSha256) == .orderedSame else {
            try? FileManager.default.removeItem(at: tmpUrl)
            throw NSError(
                domain: "ShuddhiUpdater",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "SHA-256 verification failed"]
            )
        }

        if FileManager.default.fileExists(atPath: dest.path) {
            try? FileManager.default.removeItem(at: dest)
        }
        try FileManager.default.moveItem(at: tmpUrl, to: dest)
        return dest
    }

    private func resolveNativeInstallerScheme(otaPlistUrl: URL?, ipaRemoteUrl: URL) -> URL? {
        if let otaPlistUrl {
            let encoded = otaPlistUrl.absoluteString
                .addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? otaPlistUrl.absoluteString
            if let itms = URL(string: "itms-services://?action=download-manifest&url=\(encoded)") {
                return itms
            }
        }
        let encodedIpa = ipaRemoteUrl.absoluteString
            .addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ipaRemoteUrl.absoluteString
        for scheme in ["sidestore", "altstore"] {
            if let probe = URL(string: "\(scheme)://"),
               UIApplication.shared.canOpenURL(probe),
               let installUrl = URL(string: "\(scheme)://install?url=\(encodedIpa)") {
                return installUrl
            }
        }
        return nil
    }

    private func launchDirectUpgrade(localFile: URL, schemeUrl: URL?) {
        if let schemeUrl {
            UIApplication.shared.open(schemeUrl)
            return
        }
        // Present direct OS file/installer handoff sheet for the verified cached IPA.
        guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
              let root = scene.windows.first(where: { $0.isKeyWindow })?.rootViewController else {
            return
        }
        let activity = UIActivityViewController(activityItems: [localFile], applicationActivities: nil)
        activity.popoverPresentationController?.sourceView = root.view
        root.present(activity, animated: true)
    }

    static func parseSha256Sums(_ raw: String) -> [String: String] {
        var map: [String: String] = [:]
        for line in raw.split(whereSeparator: \.isNewline) {
            let parts = line.trimmingCharacters(in: .whitespaces).split(maxSplits: 1, whereSeparator: \.isWhitespace)
            guard parts.count == 2 else { continue }
            let digest = String(parts[0]).lowercased()
            guard digest.count == 64 else { continue }
            let fileName = String(parts[1])
                .trimmingCharacters(in: CharacterSet(charactersIn: "* "))
                .split(separator: "/")
                .last
                .map(String.init) ?? ""
            if !fileName.isEmpty {
                map[fileName] = digest
            }
        }
        return map
    }

    static func fileSha256Hex(_ url: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }
        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 65_536) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    static func compareSemver(_ lhs: String, _ rhs: String) -> Int {
        let parse: (String) -> [Int] = { raw in
            raw.trimmingCharacters(in: CharacterSet(charactersIn: "vV"))
                .split(separator: "-").first.map(String.init)
                .map { $0.split(separator: ".").prefix(3).map { Int($0) ?? 0 } } ?? [0, 0, 0]
        }
        let a = parse(lhs)
        let b = parse(rhs)
        for i in 0..<3 {
            let av = i < a.count ? a[i] : 0
            let bv = i < b.count ? b[i] : 0
            if av != bv { return av - bv }
        }
        return 0
    }
}

private struct GithubRelease: Decodable {
    let tagName: String
    let assets: [GithubAsset]

    enum CodingKeys: String, CodingKey {
        case tagName = "tag_name"
        case assets
    }
}

private struct GithubAsset: Decodable {
    let name: String
    let browserDownloadUrl: String

    enum CodingKeys: String, CodingKey {
        case name
        case browserDownloadUrl = "browser_download_url"
    }
}
