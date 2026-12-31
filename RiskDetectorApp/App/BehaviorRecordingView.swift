import CloudPhoneRiskKit
import Combine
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
    @State private var freeMode = false
    @State private var stats: BehaviorRecordingStats?
    @State private var target = CGPoint(x: 0.5, y: 0.5)
    @State private var drag = CGSize.zero
    @Environment(\.scenePhase) private var scenePhase
    private let refresh = Timer.publish(every: 0.2, on: .main, in: .common).autoconnect()
    @State private var tapCount = 0
    @State private var status = "尚未录制"
    @State private var exportFile: ExportFile?
    @State private var pendingExport: URL?

    private var trimmedTag: String { deviceTag.trimmingCharacters(in: .whitespacesAndNewlines) }

    var body: some View {
        NavigationView {
            VStack(spacing: 8) {
                if !isRecording {
                    Picker("标签", selection: $label) {
                        ForEach(SampleLabel.allCases) { Text($0.title).tag($0) }
                    }
                    .pickerStyle(SegmentedPickerStyle())
                    TextField("设备代号，例如 phone-01", text: $deviceTag)
                        .textFieldStyle(RoundedBorderTextFieldStyle())
                        .autocapitalization(.none)
                        .disableAutocorrection(true)
                    Toggle("自由操作模式（手动停止）", isOn: $freeMode)
                    Text("仅限知情同意的测试。录制触摸与运动数据，请勿输入隐私信息。导出时请保存到本机。")
                        .font(.caption).foregroundColor(.secondary)
                    Text(status).font(.caption)
                } else if let stats {
                    hud(stats)
                }
                if isRecording {
                    StopButton(action: stop).frame(height: 44)
                } else {
                    Button(freeMode ? "开始自由录制" : "开始 60 秒引导录制", action: start)
                        .disabled(trimmedTag.isEmpty)
                }
                if isRecording && !freeMode {
                    guidedArea
                } else {
                    practiceArea
                }
            }
            .padding()
            .navigationTitle("行为采集")
            .navigationBarTitleDisplayMode(.inline)
            .background(GeometryReader { proxy in
                Color.clear.onChange(of: proxy.size) { _ in
                    if isRecording { interrupt("窗口尺寸变化，请保持方向不变并重新录制") }
                }
            })
        }
        .ignoresSafeArea(.keyboard)
        .navigationViewStyle(StackNavigationViewStyle())
        .onReceive(refresh) { _ in updateStats() }
        .onChange(of: scenePhase) { phase in
            if phase != .active { interrupt("离开前台，录制已取消") }
        }
        .onDisappear { interrupt("离开采集页，录制已取消") }
        .sheet(item: $exportFile, onDismiss: removeExport) { ShareSheet(url: $0.url) }
    }

    private func hud(_ snapshot: BehaviorRecordingStats) -> some View {
        let hz = snapshot.imuHz.map { String(format: "%.1f", $0) } ?? "—"
        let delta = snapshot.touchMinusImuMs.map { String(format: "%+.1f", $0) } ?? "—"
        return VStack(spacing: 3) {
            Text("\(snapshot.elapsed, specifier: "%.1f") s    Touch \(snapshot.touchCount)    IMU \(snapshot.motionCount)")
            Text("\(hz) Hz    最近 Touch − IMU：\(delta) ms")
            if snapshot.isTruncated {
                Text("已达录制上限，数据不完整").foregroundColor(.red)
            } else if snapshot.elapsed > 1 && (snapshot.motionCount < 2 || (snapshot.lastMotionAge ?? 0) > 0.5) {
                Text("未收到连续 IMU，检查设备与运动权限").foregroundColor(.red)
            }
        }
        .font(.system(.caption, design: .monospaced))
    }

    @ViewBuilder private var guidedArea: some View {
        let seconds = stats?.elapsed ?? 0
        ProgressView(value: min(seconds, 60), total: 60)
        if seconds < 20 {
            Text("1/3  自然上下浏览，遇到感兴趣的内容可停留")
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 12) {
                    ForEach(1...30, id: \.self) { index in
                        Text("周末路线 \(index)").font(.headline)
                        Text(Self.routes[(index - 1) % Self.routes.count])
                        Divider()
                    }
                }
            }
        } else if seconds < 40 {
            Text("2/3  轻点蓝色目标，跟随它切换位置")
            targetArea(mixed: false)
        } else if seconds < 60 {
            Text("3/3  连点几次蓝球，再短拖到附近，交替进行")
            targetArea(mixed: true)
        } else {
            Text("完成，请松手").frame(maxHeight: .infinity)
        }
    }

    private static let routes = [
        "从河边的木栈道出发，走到桥下的咖啡馆。清晨人少，适合慢慢看水鸟。",
        "在老街书店挑本书，再沿石板路去小广场。下午三点有露天演出。",
        "骑车穿过林荫道，到湖畔草坪休息。返程可以沿着西岸看日落。",
        "逛完早市，把新鲜水果带去山脚野餐。北侧步道有几段台阶。"
    ]

    private func targetArea(mixed: Bool) -> some View {
        GeometryReader { proxy in
            let width = max(1, proxy.size.width - 64)
            let height = max(1, proxy.size.height - 64)
            ZStack {
                Color.secondary.opacity(0.08)
                if mixed {
                    Text("\(tapCount)").foregroundColor(.white)
                        .frame(width: 60, height: 60).background(Color.blue).clipShape(Circle())
                        .gesture(DragGesture(minimumDistance: 0, coordinateSpace: .global)
                            .onChanged { drag = $0.translation }
                            .onEnded { value in
                                let move = value.translation
                                if hypot(move.width, move.height) < 6 {
                                    tapCount += 1
                                } else {
                                    target.x = min(1, max(0, target.x + move.width / width))
                                    target.y = min(1, max(0, target.y + move.height / height))
                                }
                                drag = .zero
                            })
                        .position(x: 32 + min(width, max(0, target.x * width + drag.width)),
                                  y: 32 + min(height, max(0, target.y * height + drag.height)))
                } else {
                    Button {
                        target = CGPoint(x: .random(in: target.x < 0.5 ? 0.55...1 : 0...0.45),
                                         y: .random(in: 0...1))
                    } label: {
                        Text("点我").foregroundColor(.white)
                            .frame(width: 60, height: 60).background(Color.blue).clipShape(Circle())
                    }
                    .position(x: 32 + target.x * width, y: 32 + target.y * height)
                }
            }
        }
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
        target = CGPoint(x: .random(in: 0...1), y: .random(in: 0...1))
        drag = .zero
        isRecording = CPRiskKit.shared.startBehaviorSequenceRecording(label: label.rawValue, deviceTag: trimmedTag)
        if isRecording {
            updateStats()
        } else {
            status = "无法开始：请检查前台窗口和 SDK 录制状态"
        }
    }

    private func updateStats() {
        guard isRecording else { return }
        guard let current = CPRiskKit.shared.behaviorRecordingStats() else {
            interrupt("录制已中断，请重试")
            return
        }
        stats = current
        // 给最后一个 began 留足 150 ms 窗口和回调余量。
        if !freeMode && current.elapsed >= 60.25 { stop(nil) }
    }

    private func interrupt(_ reason: String) {
        guard isRecording else { return }
        isRecording = false
        _ = CPRiskKit.shared.stopBehaviorSequenceRecording()
        status = reason
    }

    private func stop(_ stopTouch: UITouch?) {
        isRecording = false
        guard var recording = CPRiskKit.shared.stopBehaviorSequenceRecording() else {
            status = "录制已中断，没有可导出的数据"
            return
        }
        // sendEvent 在按钮动作之前已保存 ended。按同一事件的时间和位置匹配，避免误删其他手指。
        if let touch = stopTouch {
            let point = touch.location(in: nil)
            recording.stopTouchId = recording.touches.last {
                $0.phase == .ended && $0.timestamp == touch.timestamp
                    && $0.x == Double(point.x) && $0.y == Double(point.y)
            }?.touchId
        }
        recording.collectionMode = freeMode ? "free" : "guided"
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

private struct StopButton: UIViewRepresentable {
    let action: (UITouch?) -> Void

    final class Coordinator: NSObject {
        var action: (UITouch?) -> Void
        init(_ action: @escaping (UITouch?) -> Void) { self.action = action }

        @objc func tapped(_ sender: UIButton, event: UIEvent?) {
            action(event?.touches(for: sender)?.first { $0.phase == .ended })
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(action) }

    func makeUIView(context: Context) -> UIButton {
        let button = UIButton(type: .system)
        button.setTitle("停止并导出", for: .normal)
        button.addTarget(context.coordinator, action: #selector(Coordinator.tapped(_:event:)), for: .touchUpInside)
        return button
    }

    func updateUIView(_ button: UIButton, context: Context) { context.coordinator.action = action }
}

private struct ShareSheet: UIViewControllerRepresentable {
    let url: URL

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: [url], applicationActivities: nil)
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}
