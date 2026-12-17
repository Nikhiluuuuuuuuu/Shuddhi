import AppIntents
import Foundation
import ShuddhiKit

/// Apple Shortcuts action ("Clean Tracking URL") powered offline by `shuddhi_ffi`,
/// recording telemetry-free counters into the shared App Group store.
@available(iOS 16.0, macOS 13.0, *)
struct CleanUrlIntent: AppIntent {
    static var title: LocalizedStringResource = "Clean Tracking URL"
    static var description = IntentDescription("Strips tracking tokens and email/social wrappers locally without network telemetry.")

    @Parameter(title: "URL")
    var url: String

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let cleaned = try cleanUrlMobile(rawUrl: url, preset: .balanced)
        ShuddhiSharedStore.shared.recordUrlCleaning(cleaned)
        return .result(value: cleaned.cleanedUrl)
    }
}
