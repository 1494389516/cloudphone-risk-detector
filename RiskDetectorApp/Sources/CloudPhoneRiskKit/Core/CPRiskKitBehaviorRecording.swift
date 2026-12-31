import Foundation
#if canImport(UIKit)
import UIKit
#endif

extension CPRiskKit {
    /// 开始录制原始触摸/运动序列，用于离线训练。默认不录制，且录制内容不写盘、不进入报告、不上传。
    ///
    /// 会记录整个 App 内的触摸坐标，可能还原出键盘输入等内容；请仅对知情同意的测试人员启用。
    /// - Returns: SDK 未启动、已在录制或当前平台不支持时返回 `false`。
    @MainActor
    public func startBehaviorSequenceRecording(label: String, deviceTag: String) -> Bool {
#if canImport(UIKit)
        guard touchCapture.isStarted else { return false }
        let fingerprint = DeviceFingerprint.current()
        let bounds = UIScreen.main.bounds
        let started = BehaviorSequenceRecorder.shared.start(
            label: label,
            deviceTag: deviceTag,
            device: .init(
                hardwareMachine: fingerprint.hardwareMachine ?? "unknown",
                systemVersion: fingerprint.systemVersion,
                screenWidth: Double(bounds.width),
                screenHeight: Double(bounds.height)
            ),
            uptime: ProcessInfo.processInfo.systemUptime
        )
        if started { motionSampler.setSequenceRecording(true) }
        return started
#else
        return false
#endif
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
