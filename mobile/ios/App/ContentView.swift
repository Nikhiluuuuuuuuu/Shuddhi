import ShuddhiKit
import SwiftUI
import UIKit

/// Minimal iOS 26 Liquid Glass companion showing live automatic purification stats
/// and a bottom-anchored self-update CTA — zero manual copy/paste controls.
struct ContentView: View {
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var updater = ShuddhiUpdater()
    @State private var stats = ShuddhiSharedStore.shared.snapshot()

    private let columns = [
        GridItem(.flexible(), spacing: 14),
        GridItem(.flexible(), spacing: 14),
    ]

    var body: some View {
        ZStack {
            ambientCanvas
                .ignoresSafeArea()

            VStack(alignment: .leading, spacing: 20) {
                headerRow

                AdaptiveGlassContainer(spacing: 14) {
                    LazyVGrid(columns: columns, spacing: 14) {
                        StatGlassCard(
                            title: "Links Cleaned",
                            value: "\(stats.linksCleaned)",
                            symbol: "sparkles",
                            tint: .green
                        )
                        StatGlassCard(
                            title: "Trackers Stripped",
                            value: "\(stats.trackersStripped)",
                            symbol: "shield.lefthalf.filled",
                            tint: .blue
                        )
                        StatGlassCard(
                            title: "Redirects Bypassed",
                            value: "\(stats.hopsUnwrapped)",
                            symbol: "arrow.triangle.branch",
                            tint: .indigo
                        )
                        StatGlassCard(
                            title: "Bytes Saved",
                            value: formatCompactBytes(stats.bytesSaved),
                            symbol: "arrow.down.circle",
                            tint: .teal
                        )
                    }
                }

                Spacer(minLength: 0)
            }
            .padding(.horizontal, 20)
            .padding(.top, 24)
        }
        .safeAreaInset(edge: .bottom) {
            bottomUpdateBar
        }
        .onAppear {
            refreshStats()
            autoCleanClipboardIfUrlPresent()
        }
        .onChange(of: scenePhase) { newPhase in
            if newPhase == .active {
                refreshStats()
                autoCleanClipboardIfUrlPresent()
            }
        }
    }

    private var ambientCanvas: some View {
        LinearGradient(
            colors: [
                Color(.systemGroupedBackground),
                Color(.secondarySystemGroupedBackground),
            ],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    private var headerRow: some View {
        HStack(alignment: .center, spacing: 12) {
            VStack(alignment: .leading, spacing: 3) {
                Text("Shuddhi")
                    .font(.system(.largeTitle, design: .rounded).weight(.bold))
                    .foregroundStyle(.primary)
                Text("Automatic URL Protection")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            HStack(spacing: 6) {
                Circle()
                    .fill(Color.green)
                    .frame(width: 8, height: 8)
                Text("Active")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.primary)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .adaptiveGlassCapsule()
            .accessibilityElement(children: .combine)
            .accessibilityLabel("Protection Active")
        }
    }

    private var bottomUpdateBar: some View {
        VStack(spacing: 8) {
            if let caption = updateStatusCaption {
                Text(caption)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }

            Button {
                updater.checkAndUpgrade()
            } label: {
                HStack(spacing: 8) {
                    if isBusyUpdating {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: updateButtonSymbol)
                    }
                    Text(updateButtonTitle)
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity)
                .frame(minHeight: 50)
            }
            .adaptiveGlassProminentButton()
            .disabled(isBusyUpdating)
            .accessibilityLabel(updateButtonTitle)
        }
        .padding(.horizontal, 20)
        .padding(.top, 12)
        .padding(.bottom, 14)
    }

    private var isBusyUpdating: Bool {
        switch updater.state {
        case .checking, .downloading, .verifying:
            return true
        default:
            return false
        }
    }

    private var updateButtonTitle: String {
        switch updater.state {
        case .idle:
            return "Check for Updates"
        case .checking:
            return "Checking for Updates..."
        case .upToDate:
            return "Up to Date · v\(updater.currentVersion)"
        case .downloading(let version, let progress):
            let pct = Int((progress * 100).rounded())
            return "Downloading v\(version) (\(pct)%)"
        case .verifying(let version):
            return "Verifying v\(version)..."
        case .upgradedRules(let version):
            return "Rules Upgraded · v\(version)"
        case .readyToInstall(let version, _, _):
            return "Install Update v\(version)"
        case .failed:
            return "Retry Update Check"
        }
    }

    private var updateButtonSymbol: String {
        switch updater.state {
        case .upToDate, .upgradedRules:
            return "checkmark.circle.fill"
        case .readyToInstall:
            return "arrow.down.circle.fill"
        case .failed:
            return "arrow.clockwise.circle"
        default:
            return "arrow.triangle.2.circlepath"
        }
    }

    private var updateStatusCaption: String? {
        switch updater.state {
        case .idle:
            return "Version \(updater.currentVersion)"
        case .upToDate(let ver):
            return "Shuddhi v\(ver) is the latest release"
        case .upgradedRules(let ver):
            return "Verified rule pack updated for v\(ver)"
        case .readyToInstall(let ver, _, _):
            return "v\(ver) verified via SHA-256 and ready to install"
        case .failed(let msg):
            return msg
        default:
            return nil
        }
    }

    private func refreshStats() {
        stats = ShuddhiSharedStore.shared.snapshot()
    }

    private func autoCleanClipboardIfUrlPresent() {
        UIPasteboard.general.detectPatterns(for: [.probableWebURL]) { result in
            guard case .success(let patterns) = result,
                  patterns.contains(.probableWebURL) else {
                return
            }
            DispatchQueue.main.async {
                guard let raw = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
                      !raw.isEmpty,
                      !ShuddhiSharedStore.shared.shouldSkipAutoClipboard(text: raw) else {
                    return
                }
                let textRes = cleanTextMobile(rawText: raw, preset: .balanced)
                if textRes.changed, textRes.cleanedText != raw {
                    ShuddhiSharedStore.shared.markAutoClipboardCleaned(textRes.cleanedText)
                    UIPasteboard.general.string = textRes.cleanedText
                    ShuddhiSharedStore.shared.recordTextCleaning(textRes)
                    refreshStats()
                }
            }
        }
    }

    private func formatCompactBytes(_ bytes: Int) -> String {
        if bytes < 1_024 {
            return "\(bytes) B"
        } else if bytes < 1_048_576 {
            return String(format: "%.1f KB", Double(bytes) / 1_024.0)
        }
        return String(format: "%.1f MB", Double(bytes) / 1_048_576.0)
    }
}

private struct StatGlassCard: View {
    let title: String
    let value: String
    let symbol: String
    let tint: Color

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Image(systemName: symbol)
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(tint)

            VStack(alignment: .leading, spacing: 2) {
                Text(value)
                    .font(.system(.title2, design: .rounded).weight(.bold))
                    .monospacedDigit()
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)

                Text(title)
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
        .adaptiveGlassCard(cornerRadius: 22)
        .accessibilityElement(children: .combine)
    }
}

private struct AdaptiveGlassContainer<Content: View>: View {
    let spacing: CGFloat
    @ViewBuilder let content: () -> Content

    var body: some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            GlassEffectContainer(spacing: spacing) {
                content()
            }
        } else {
            content()
        }
        #else
        content()
        #endif
    }
}

private extension View {
    @ViewBuilder
    func adaptiveGlassCard(cornerRadius: CGFloat) -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            self.glassEffect(.regular, in: .rect(cornerRadius: cornerRadius))
        } else {
            self
                .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.8)
                )
        }
        #else
        self
            .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.8)
            )
        #endif
    }

    @ViewBuilder
    func adaptiveGlassCapsule() -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            self.glassEffect(.regular, in: .capsule)
        } else {
            self.background(.ultraThinMaterial, in: Capsule())
        }
        #else
        self.background(.ultraThinMaterial, in: Capsule())
        #endif
    }

    @ViewBuilder
    func adaptiveGlassProminentButton() -> some View {
        #if compiler(>=6.2)
        if #available(iOS 26.0, *) {
            self.buttonStyle(.glassProminent)
        } else {
            self
                .buttonStyle(.borderedProminent)
                .clipShape(Capsule())
        }
        #else
        self
            .buttonStyle(.borderedProminent)
            .clipShape(Capsule())
        #endif
    }
}
