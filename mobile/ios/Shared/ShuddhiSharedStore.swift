import Foundation
import ShuddhiKit

/// Shared App Group container store synchronizing cleaning stats and verified pack metadata
/// across the main iOS app, Share Sheet extension, Safari Web Extension, and Apple Shortcuts.
public final class ShuddhiSharedStore {
    public static let appGroupId = "group.dev.shuddhi.shared"
    public static let shared = ShuddhiSharedStore()

    public struct StatsSnapshot: Equatable {
        public let linksCleaned: Int
        public let trackersStripped: Int
        public let hopsUnwrapped: Int
        public let bytesSaved: Int

        public init(linksCleaned: Int, trackersStripped: Int, hopsUnwrapped: Int, bytesSaved: Int) {
            self.linksCleaned = linksCleaned
            self.trackersStripped = trackersStripped
            self.hopsUnwrapped = hopsUnwrapped
            self.bytesSaved = bytesSaved
        }
    }

    private enum Keys {
        static let linksCleaned = "shuddhi.stats.linksCleaned"
        static let trackersStripped = "shuddhi.stats.trackersStripped"
        static let hopsUnwrapped = "shuddhi.stats.hopsUnwrapped"
        static let bytesSaved = "shuddhi.stats.bytesSaved"
        static let lastClipboardCleanHash = "shuddhi.lastClipboardCleanHash"
        static let installedPackVersion = "shuddhi.installedPackVersion"
    }

    private let defaults: UserDefaults

    public init(defaults: UserDefaults? = UserDefaults(suiteName: ShuddhiSharedStore.appGroupId)) {
        self.defaults = defaults ?? .standard
    }

    public func snapshot() -> StatsSnapshot {
        StatsSnapshot(
            linksCleaned: defaults.integer(forKey: Keys.linksCleaned),
            trackersStripped: defaults.integer(forKey: Keys.trackersStripped),
            hopsUnwrapped: defaults.integer(forKey: Keys.hopsUnwrapped),
            bytesSaved: defaults.integer(forKey: Keys.bytesSaved)
        )
    }

    public func recordUrlCleaning(_ result: FfiCleaningResult) {
        guard result.changed else { return }
        let saved = max(0, result.originalUrl.utf8.count - result.cleanedUrl.utf8.count)
        increment(
            links: 1,
            trackers: max(1, result.removedParams.count),
            hops: result.unwrappedHops.count,
            bytes: saved
        )
    }

    public func recordTextCleaning(_ result: FfiTextCleaningResult) {
        guard result.changed else { return }
        let saved = max(0, result.originalText.utf8.count - result.cleanedText.utf8.count)
        increment(
            links: max(1, Int(result.urlsCleaned)),
            trackers: max(1, Int(result.totalParamsRemoved)),
            hops: 0,
            bytes: saved
        )
    }

    public func increment(links: Int, trackers: Int, hops: Int, bytes: Int) {
        defaults.set(defaults.integer(forKey: Keys.linksCleaned) + links, forKey: Keys.linksCleaned)
        defaults.set(defaults.integer(forKey: Keys.trackersStripped) + trackers, forKey: Keys.trackersStripped)
        defaults.set(defaults.integer(forKey: Keys.hopsUnwrapped) + hops, forKey: Keys.hopsUnwrapped)
        defaults.set(defaults.integer(forKey: Keys.bytesSaved) + bytes, forKey: Keys.bytesSaved)
    }

    public func shouldSkipAutoClipboard(text: String) -> Bool {
        defaults.string(forKey: Keys.lastClipboardCleanHash) == stableDigest(text)
    }

    public func markAutoClipboardCleaned(_ text: String) {
        defaults.set(stableDigest(text), forKey: Keys.lastClipboardCleanHash)
    }

    public var installedPackVersion: String? {
        get { defaults.string(forKey: Keys.installedPackVersion) }
        set { defaults.set(newValue, forKey: Keys.installedPackVersion) }
    }

    public func sharedRulePackDirectory() -> URL? {
        if let groupUrl = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: Self.appGroupId) {
            return groupUrl.appendingPathComponent("ShuddhiPacks", isDirectory: true)
        }
        return FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("ShuddhiPacks", isDirectory: true)
    }

    private func stableDigest(_ value: String) -> String {
        var hash: UInt64 = 14_695_981_039_346_656_037
        for byte in value.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 1_099_511_628_211
        }
        return String(hash, radix: 16)
    }
}
