import ShuddhiKit
import UIKit
import UniformTypeIdentifiers

/// iOS Share Sheet Extension stripping social-graph identity leaks (`si=`, `igsh=`, `s=`)
/// and redirect wrappers offline via `shuddhi_ffi.cleanUrlMobile` in < 1 ms and recording
/// shared App Group statistics automatically.
final class ShareViewController: UIViewController {
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        handleIncomingSharedItems()
    }

    private func handleIncomingSharedItems() {
        guard let item = extensionContext?.inputItems.first as? NSExtensionItem,
              let providers = item.attachments else {
            extensionContext?.completeRequest(returningItems: nil)
            return
        }

        for provider in providers {
            if provider.hasItemConformingToTypeIdentifier(UTType.url.identifier) {
                provider.loadItem(forTypeIdentifier: UTType.url.identifier) { [weak self] data, _ in
                    if let url = data as? URL,
                       let cleaned = try? cleanUrlMobile(rawUrl: url.absoluteString, preset: .balanced) {
                        ShuddhiSharedStore.shared.markAutoClipboardCleaned(cleaned.cleanedUrl)
                        UIPasteboard.general.string = cleaned.cleanedUrl
                        ShuddhiSharedStore.shared.recordUrlCleaning(cleaned)
                    }
                    DispatchQueue.main.async {
                        self?.extensionContext?.completeRequest(returningItems: nil)
                    }
                }
                return
            }
            if provider.hasItemConformingToTypeIdentifier(UTType.plainText.identifier) {
                provider.loadItem(forTypeIdentifier: UTType.plainText.identifier) { [weak self] data, _ in
                    if let text = data as? String {
                        let res = cleanTextMobile(rawText: text, preset: .balanced)
                        ShuddhiSharedStore.shared.markAutoClipboardCleaned(res.cleanedText)
                        UIPasteboard.general.string = res.cleanedText
                        ShuddhiSharedStore.shared.recordTextCleaning(res)
                    }
                    DispatchQueue.main.async {
                        self?.extensionContext?.completeRequest(returningItems: nil)
                    }
                }
                return
            }
        }
        extensionContext?.completeRequest(returningItems: nil)
    }
}
