import CloudPhoneRiskKit
import SwiftUI
import UIKit

struct BehaviorRecordingView: View {
    private enum SampleLabel: String, CaseIterable, Identifiable {
        case human
        case autoClicker = "auto_clicker"
        case scriptReplay = "script_replay"
        case remoteControl = "remote_control"

        var id: String { rawValue }

        var title: String {
            switch self {
            case .human: return "真人"
            case .autoClicker: return "连点器"
            case .scriptReplay: return "脚本/回放"
            case .remoteControl: return "远程操控"
            }
        }
    }

    private struct ExportFile: Identifiable {
        let url: URL
        var id: String { url.path }
    }

    @AppStorage("behavior_recording.device_tag") private var deviceTag = ""
    @State private var label = SampleLabel.human
    @State private var isRecording = false
    @State private var tapCount = 0
    @State private var status = "尚未录制"
    @State private var exportFile: ExportFile?
    @State private var pendingExport: URL?

    private var trimmedTag: String { deviceTag.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        NavigationView {
            VStack(spacing: 12) {
                Picker("标签", selection: $label) {
                    ForEach(SampleLabel.allCases) { Text($0.title).tag($0) }
                }
                .pickerStyle(SegmentedPickerStyle())
                .disabled(isRecording)
                TextField("设备代号，例如 phone-01", text: $deviceTag)
                    .textFieldStyle(RoundedBorderTextFieldStyle())
                    .autocapitalization(.none)
                    .disableAutocorrection(true)
                    .disabled(isRecording)
                Button(isRecording ? "停止并导出" : "开始录制") {
                    isRecording ? stop() : start()
                }
                .disabled(!isRecording && trimmedTag.isEmpty)
                Text(status).font(.caption).foregroundColor(.secondary)
                practiceArea
            }
            .padding()
            .navigationTitle("行为采集")
        }
        .navigationViewStyle(StackNavigationViewStyle())
        .sheet(item: $exportFile, onDismiss: removeExport) { ShareSheet(url: $0.url) }
    }

    private var practiceArea: some View {
        ScrollView {
            LazyVStack(spacing: 8) {
                ForEach(0..<60, id: \.self) { row in
                    HStack(spacing: 8) {
                        ForEach(0..<3, id: \.self) { column in
                            Button("\(row * 3 + column + 1)") { tapCount += 1 }
                                .frame(maxWidth: .infinity, minHeight: 56)
                                .background(Color.accentColor.opacity(0.12))
                                .cornerRadius(8)
                        }
                    }
                }
            }
        }
        .overlay(Text("点击 \(tapCount)").font(.caption2).padding(4), alignment: .topTrailing)
    }

    private func start() {
        UIApplication.shared.sendAction(#selector(UIResponder.resignFirstResponder), to: nil, from: nil, for: nil)
        tapCount = 0
        isRecording = CPRiskKit.shared.startBehaviorSequenceRecording(label: label.rawValue, deviceTag: trimmedTag)
        status = isRecording ? "录制中：请在下方点击和滑动" : "无法开始：SDK 未启动或正在录制"
    }

    private func stop() {
        isRecording = false
        guard let recording = CPRiskKit.shared.stopBehaviorSequenceRecording() else {
            status = "录制已中断，没有可导出的数据"
            return
        }
        do {
            let url = FileManager.default.temporaryDirectory
                .appendingPathComponent("behavior-\(recording.label)-\(recording.recordingID).json")
            try recording.jsonData().write(to: url, options: [.atomic, .completeFileProtection])
            status = "触摸 \(recording.touches.count) 条，运动 \(recording.motions.count) 条"
                + (recording.isTruncated ? "（已达上限，后续数据未保存）" : "")
            exportFile = ExportFile(url: url)
            pendingExport = url
        } catch {
            status = "导出失败：\(error.localizedDescription)"
        }
    }

    private func removeExport() {
        if let url = pendingExport { try? FileManager.default.removeItem(at: url) }
        pendingExport = nil
    }
}

private struct ShareSheet: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
