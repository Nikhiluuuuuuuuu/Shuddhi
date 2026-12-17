import ShuddhiKit
import SwiftUI
import UIKit

struct ContentView: View {
    @State private var inputUrl = "https://youtu.be/dQw4w9WgXcQ?si=LeakTok&t=42&utm_source=ios"
    @State private var cleanedUrl = ""
    @State private var metaText = ""
    @State private var presetIndex = 0
    @State private var copiedBanner = false

    private let presetLabels = ["Balanced", "Conservative", "Strict", "Share-Ready"]

    private var activePreset: FfiCleaningPreset {
        switch presetIndex {
        case 1: return .conservative
        case 2: return .strict
        case 3: return .shareReady
        default: return .balanced
        }
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("Shuddhi v\(shuddhiFfiVersion())")
                    .font(.system(size: 26, weight: .bold))
                    .foregroundColor(.white)

                Text("Pure-Rust offline tracker purifier, Share Sheet extension & Shortcuts engine")
                    .font(.footnote)
                    .foregroundColor(.gray)

                Picker("Preset", selection: $presetIndex) {
                    ForEach(0..<presetLabels.count, id: \.self) { idx in
                        Text(presetLabels[idx]).tag(idx)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: presetIndex) { _ in purify(copy: false) }

                TextField("Paste URL...", text: $inputUrl, axis: .vertical)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .padding(12)
                    .background(Color(white: 0.08))
                    .cornerRadius(10)
                    .foregroundColor(.white)
                    .font(.system(.subheadline, design: .monospaced))

                HStack(spacing: 10) {
                    Button {
                        purify(copy: true)
                    } label: {
                        Text(copiedBanner ? "Copied!" : "Clean & Copy")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                            .background(Color.green)
                            .foregroundColor(.black)
                            .cornerRadius(10)
                    }

                    Button {
                        if let paste = UIPasteboard.general.string, !paste.isEmpty {
                            inputUrl = paste
                            purify(copy: false)
                        }
                    } label: {
                        Text("Paste")
                            .fontWeight(.medium)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                            .background(Color(white: 0.14))
                            .foregroundColor(.white)
                            .cornerRadius(10)
                    }
                }

                Text(cleanedUrl.isEmpty ? inputUrl : cleanedUrl)
                    .font(.system(.subheadline, design: .monospaced))
                    .foregroundColor(Color(red: 0.49, green: 0.91, blue: 0.53))
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(white: 0.06))
                    .cornerRadius(10)
                    .textSelection(.enabled)

                if !metaText.isEmpty {
                    Text(metaText)
                        .font(.caption)
                        .foregroundColor(.gray)
                }

                VStack(alignment: .leading, spacing: 6) {
                    Text("iOS Integrations")
                        .font(.headline)
                        .foregroundColor(.white)
                    Text("• Share Sheet: Tap Share on any link -> Shuddhi strips trackers and copies the clean URL.")
                        .font(.caption)
                        .foregroundColor(.gray)
                    Text("• Apple Shortcuts: Use the built-in 'Clean Tracking URL' action offline.")
                        .font(.caption)
                        .foregroundColor(.gray)
                }
                .padding(.top, 8)
            }
            .padding(20)
        }
        .background(Color.black.ignoresSafeArea())
        .onAppear { purify(copy: false) }
    }

    private func purify(copy: Bool) {
        let trimmed = inputUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        do {
            let res = try cleanUrlMobile(rawUrl: trimmed, preset: activePreset)
            cleanedUrl = res.cleanedUrl
            let keys = res.removedParams.map { $0.isIdentityLeak ? "\($0.key) (ID)" : $0.key }.joined(separator: ", ")
            metaText = (res.changed ? "Removed \(res.removedParams.count) param(s)" : "Already clean")
                + " · \(res.elapsedMicros) µs"
                + (keys.isEmpty ? "" : "\nStripped: \(keys)")
            if copy {
                UIPasteboard.general.string = res.cleanedUrl
                copiedBanner = true
                DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                    copiedBanner = false
                }
            }
        } catch {
            cleanedUrl = trimmed
            metaText = error.localizedDescription
        }
    }
}
