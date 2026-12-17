import SafariServices
import ShuddhiKit
import os.log

/// Native bridge for Safari Web Extension (iOS & macOS) delegating complex redirect
/// unwrapping cleanly to `shuddhi_ffi` and synchronizing stats via App Groups.
final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        guard let item = context.inputItems.first as? NSExtensionItem,
              let msg = item.userInfo?[SFExtensionMessageKey] as? [String: Any] else {
            context.completeRequest(returningItems: nil)
            return
        }

        let response = NSExtensionItem()
        if let action = msg["action"] as? String, action == "get_stats" {
            let snap = ShuddhiSharedStore.shared.snapshot()
            response.userInfo = [SFExtensionMessageKey: [
                "linksCleaned": snap.linksCleaned,
                "trackersStripped": snap.trackersStripped,
                "hopsUnwrapped": snap.hopsUnwrapped,
                "bytesSaved": snap.bytesSaved
            ]]
            context.completeRequest(returningItems: [response])
            return
        }

        guard let rawUrl = msg["url"] as? String else {
            context.completeRequest(returningItems: nil)
            return
        }

        if let res = try? cleanUrlMobile(rawUrl: rawUrl, preset: .balanced) {
            ShuddhiSharedStore.shared.recordUrlCleaning(res)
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
