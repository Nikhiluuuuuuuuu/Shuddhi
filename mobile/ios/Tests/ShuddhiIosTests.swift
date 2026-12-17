import XCTest
@testable import Shuddhi
import ShuddhiKit

final class ShuddhiIosTests: XCTestCase {
    func testSharedStoreRecordsUrlCleaningAndIsolatesCounters() throws {
        let suiteName = "group.dev.shuddhi.test.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        let store = ShuddhiSharedStore(defaults: defaults)

        let outcome = try cleanUrlMobile(
            rawUrl: "https://youtu.be/dQw4w9WgXcQ?si=LeakTok&t=42&utm_source=ios",
            preset: .balanced
        )
        XCTAssertTrue(outcome.changed)
        XCTAssertEqual(outcome.cleanedUrl, "https://youtu.be/dQw4w9WgXcQ?t=42")

        store.recordUrlCleaning(outcome)
        let snap = store.snapshot()
        XCTAssertEqual(snap.linksCleaned, 1)
        XCTAssertGreaterThanOrEqual(snap.trackersStripped, 2)
        XCTAssertGreaterThan(snap.bytesSaved, 0)
    }

    func testUpdaterSemverAndSha256SumsParsing() {
        XCTAssertLessThan(ShuddhiUpdater.compareSemver("0.4.1", "0.5.0"), 0)
        XCTAssertEqual(ShuddhiUpdater.compareSemver("v0.5.0", "0.5.0"), 0)
        XCTAssertGreaterThan(ShuddhiUpdater.compareSemver("1.0.0", "0.9.9"), 0)

        let rawSums = """
        0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  ./Shuddhi-0.5.0-ios-unsigned.ipa
        """
        let map = ShuddhiUpdater.parseSha256Sums(rawSums)
        XCTAssertEqual(
            map["Shuddhi-0.5.0-ios-unsigned.ipa"],
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
    }
}
