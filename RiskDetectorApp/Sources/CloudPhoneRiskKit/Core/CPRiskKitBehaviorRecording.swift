import Foundation
#if canImport(UIKit)
import UIKit
#endif

extension CPRiskKit {
    /// 开始录制原始触摸/运动序列，用于离线训练。默认不录制，且录制内容不写盘、不进入报告、不上传。
    ///
    /// 会记录开始时主窗口内的触摸坐标，可能还原出键盘输入等内容；请仅对知情同意的测试人员启用。
    /// - Returns: 标签或代号为空、SDK 未启动、已在录制或无可用前台窗口时返回 `false`。
    @MainActor
    public func startBehaviorSequenceRecording(label: String, deviceTag: String) -> Bool {
#if canImport(UIKit)
        guard touchCapture.isStarted else { return false }
        // 多个前台场景时不能任意选择一个窗口作为坐标基准。
        let windows = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            .filter { $0.activationState == .foregroundActive }
            .flatMap(\.windows).filter(\.isKeyWindow)
        guard windows.count == 1, let window = windows.first,
              let scene = window.windowScene else { return false }
        let orientation: String
        switch scene.interfaceOrientation {
        case .portrait: orientation = "portrait"
        case .portraitUpsideDown: orientation = "portraitUpsideDown"
        case .landscapeLeft: orientation = "landscapeLeft"
        case .landscapeRight: orientation = "landscapeRight"
        default: return false
        }
        let fingerprint = DeviceFingerprint.current()
        // 与 location(in: nil) 同一坐标系，分屏时也用实际窗口的 pt 尺寸。
        let bounds = window.bounds
        let started = BehaviorSequenceRecorder.shared.start(
            label: label,
            deviceTag: deviceTag,
            device: .init(
                hardwareMachine: fingerprint.hardwareMachine ?? "unknown",
                systemVersion: fingerprint.systemVersion,
                screenWidth: Double(bounds.width),
                screenHeight: Double(bounds.height),
                screenScale: Double(scene.screen.scale),
                interfaceOrientation: orientation
            ),
            uptime: ProcessInfo.processInfo.systemUptime,
            window: ObjectIdentifier(window)
        )
        if started { motionSampler.setSequenceRecording(true) }
        return started
#else
        return false
#endif
    }

    /// 只读快照，不清空录制或评分缓冲区。
    public func behaviorRecordingStats() -> BehaviorRecordingStats? {
        BehaviorSequenceRecorder.shared.stats(uptime: ProcessInfo.processInfo.systemUptime)
    }

    /// 停止录制并取回数据；未在录制时返回 `nil`。`CPRiskKit.stop()` 会丢弃进行中的录制。
    public func stopBehaviorSequenceRecording() -> BehaviorSequenceRecording? {
        guard let recording = BehaviorSequenceRecorder.shared.stop(uptime: ProcessInfo.processInfo.systemUptime) else {
            return nil
        }
#if canImport(UIKit)
        motionSampler.setSequenceRecording(false)
#endif
        return recording
    }
}
