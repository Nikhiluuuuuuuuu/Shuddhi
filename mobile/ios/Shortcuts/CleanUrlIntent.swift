import AppIntents
import Foundation
import ShuddhiKit

/// Apple Shortcuts action ("Purify URL with Shuddhi") powered offline by `shuddhi_ffi`.
@available(iOS 16.0, macOS 13.0, *)
struct CleanUrlIntent: AppIntent {
    static var title: LocalizedStringResource = "Clean Tracking URL"
    static var description = IntentDescription("Strips tracking tokens and email/social wrappers locally without network telemetry.")

    @Parameter(title: "URL")
    var url: String

    func perform() async throws -> some IntentResult & ReturnsValue<String> {
        let cleaned = try cleanUrlMobile(rawUrl: url, preset: .balanced)
        return .result(value: cleaned.cleanedUrl)
    }
}
