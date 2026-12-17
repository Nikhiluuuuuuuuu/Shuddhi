import SafariServices
import ShuddhiKit
import os.log

/// Native bridge for Safari Web Extension (iOS & macOS) delegating complex redirect
/// unwrapping cleanly to `shuddhi_ffi`.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        guard let item = context.inputItems.first as? NSExtensionItem,
              let msg = item.userInfo?[SFExtensionMessageKey] as? [String: Any],
              let rawUrl = msg["url"] as? String else {
            context.completeRequest(returningItems: nil)
            return
        }

        let response = NSExtensionItem()
        if let res = try? cleanUrlMobile(rawUrl: rawUrl, preset: .balanced) {
            response.userInfo = [SFExtensionMessageKey: [
                "cleanedUrl": res.cleanedUrl,
                "changed": res.changed,
                "removedCount": res.removedParams.count
            ]]
        } else {
            response.userInfo = [SFExtensionMessageKey: ["cleanedUrl": rawUrl, "changed": false]]
        }
        context.completeRequest(returningItems: [response])
    }
}
