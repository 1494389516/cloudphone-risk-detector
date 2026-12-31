import Foundation

/// 用于离线训练的原始触摸/运动序列。只在宿主显式开启录制时产生，不进入风险报告，SDK 不上传。
public struct BehaviorSequenceRecording: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 1

    public enum TouchPhase: String, Codable, Sendable {
        case began, moved, ended, cancelled
    }

    /// `x` / `y` 为窗口坐标（pt）；时间戳与 `MotionEvent` 同为开机后秒数。
    public struct TouchEvent: Codable, Sendable, Equatable {
        public var timestamp: TimeInterval
        /// 同一根手指从按下到抬起保持不变，录制内唯一。
        public var contactID: Int
        public var phase: TouchPhase
        public var x: Double
        public var y: Double
        public var force: Double
        public var majorRadius: Double
    }

    /// 加速度与重力单位为 g，旋转速率单位为 rad/s。
    public struct MotionEvent: Codable, Sendable, Equatable {
        public var timestamp: TimeInterval
        public var accelerationX: Double
        public var accelerationY: Double
        public var accelerationZ: Double
        public var rotationX: Double
        public var rotationY: Double
        public var rotationZ: Double
        public var gravityX: Double
        public var gravityY: Double
        public var gravityZ: Double
    }

    public var schemaVersion: Int
    public var recordingID: String
    /// 样本标签，由录制者填写，例如 `human`、`auto_clicker`。
    public var label: String
    /// 录制者自定的设备代号，用于按设备划分训练集和测试集。请勿填写真实设备标识。
    public var deviceTag: String
    public var hardwareMachine: String
    public var systemVersion: String
    public var screenWidth: Double
    public var screenHeight: Double
    public var startedAt: TimeInterval
    public var endedAt: TimeInterval
    /// 达到事件上限后丢弃了后续数据。
    public var isTruncated: Bool
    public var touches: [TouchEvent]
    public var motions: [MotionEvent]

    public func jsonData() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(self)
    }
}

final class BehaviorSequenceRecorder {
    static let shared = BehaviorSequenceRecorder()

    struct Device {
        var hardwareMachine: String
        var systemVersion: String
        var screenWidth: Double
        var screenHeight: Double
    }

    private let maxTouches: Int
    private let maxMotions: Int
    private let lock = UnfairLock()
    private var active: BehaviorSequenceRecording?
    private var contactIDs: [ObjectIdentifier: Int] = [:]
    private var nextContactID = 0

    init(maxTouches: Int = 20_000, maxMotions: Int = 36_000) {
        self.maxTouches = maxTouches
        self.maxMotions = maxMotions
    }

    var isRecording: Bool { lock.withLock { active != nil } }

    func start(label: String, deviceTag: String, device: Device, uptime: TimeInterval) -> Bool {
        lock.withLock {
            guard active == nil else { return false }
            contactIDs = [:]
            nextContactID = 0
            active = BehaviorSequenceRecording(
                schemaVersion: BehaviorSequenceRecording.currentSchemaVersion,
                recordingID: UUID().uuidString,
                label: label,
                deviceTag: deviceTag,
                hardwareMachine: device.hardwareMachine,
                systemVersion: device.systemVersion,
                screenWidth: device.screenWidth,
                screenHeight: device.screenHeight,
                startedAt: uptime,
                endedAt: uptime,
                isTruncated: false,
                touches: [],
                motions: []
            )
            return true
        }
    }

    func stop(uptime: TimeInterval) -> BehaviorSequenceRecording? {
        lock.withLock {
            var recording = active
            recording?.endedAt = uptime
            active = nil
            contactIDs = [:]
            return recording
        }
    }

    func recordTouch(
        contact: ObjectIdentifier,
        phase: BehaviorSequenceRecording.TouchPhase,
        timestamp: TimeInterval,
        x: Double,
        y: Double,
        force: Double,
        majorRadius: Double
    ) {
        lock.withLock {
            guard let count = active?.touches.count else { return }
            guard count < maxTouches else {
                active?.isTruncated = true
                return
            }
            // 录制开始前已按下的手指没有起点，丢弃其余事件，保证每条轨迹完整。
            if phase == .began {
                contactIDs[contact] = nextContactID
                nextContactID += 1
            }
            guard let contactID = contactIDs[contact] else { return }
            if phase == .ended || phase == .cancelled { contactIDs[contact] = nil }
            active?.touches.append(.init(
                timestamp: timestamp, contactID: contactID, phase: phase,
                x: x, y: y, force: force, majorRadius: majorRadius
            ))
        }
    }

    func recordMotion(_ event: BehaviorSequenceRecording.MotionEvent) {
        lock.withLock {
            guard let count = active?.motions.count else { return }
            guard count < maxMotions else {
                active?.isTruncated = true
                return
            }
            active?.motions.append(event)
        }
    }
}

/// 录制时运动采样率提高到评分采样率的整数倍；评分仍按原采样率取样，不受录制影响。
struct MotionDecimator {
    static let scoringRate = 20.0
    static let recordingFactor = 3

    private var factor = 1
    private var index = 0

    mutating func setRecording(_ recording: Bool) {
        factor = recording ? Self.recordingFactor : 1
        index = 0
    }

    mutating func shouldScore() -> Bool {
        defer { index = (index + 1) % factor }
        return index == 0
    }
}
