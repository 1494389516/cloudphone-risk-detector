import Foundation

/// 用于离线训练的原始触摸/运动序列。只在宿主显式开启录制时产生，不进入风险报告，SDK 不上传。
public struct BehaviorSequenceRecording: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 2

    public enum TouchPhase: String, Codable, Sendable {
        case began, moved, ended, cancelled
    }

    /// `x` / `y` 为窗口坐标（pt）；时间戳与 `MotionEvent` 同为开机后秒数。
    public struct TouchEvent: Codable, Sendable, Equatable {
        public var timestamp: TimeInterval
        /// 同一根手指从按下到抬起保持不变，录制内唯一。
        public var touchId: Int
        public var contactID: Int {
            get { touchId }
            set { touchId = newValue }
        }
        public var phase: TouchPhase
        public var x: Double
        public var y: Double
        public var force: Double
        public var maxForce: Double
        public var majorRadius: Double
        public var radiusTolerance: Double
    }

    /// acceleration 为 CMDeviceMotion.userAcceleration（已去重力），与 gravity 单位均为 g，rotation 为 rad/s。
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
    public var deviceCode: String
    public var deviceTag: String {
        get { deviceCode }
        set { deviceCode = newValue }
    }
    public var hardwareMachine: String
    public var systemVersion: String
    public var screenWidth: Double
    public var screenHeight: Double
    public var screenScale: Double
    public var interfaceOrientation: String
    public var targetImuHz: Int
    public var clockSource: String
    /// Unix 毫秒，仅用于审计；事件对齐一律使用开机单调秒。
    public var sessionStartWallTimeMs: Int64
    public var sessionStartMonotonicNs: Int64
    public var startedAt: TimeInterval
    public var endedAt: TimeInterval
    /// Demo 的采集协议，仅用于分层核验。
    public var collectionMode: String?
    /// 手动停止按钮的触点，保留供审计，训练时排除整条轨迹。
    public var stopTouchId: Int?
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

public struct BehaviorRecordingStats: Sendable {
    public let elapsed: TimeInterval
    public let touchCount: Int
    public let motionCount: Int
    public let lastMotionAge: TimeInterval?
    public let imuHz: Double?
    /// 最近一次触摸减最近一帧 IMU；无触摸时差值会自然增大。
    public let touchMinusImuMs: Double?
    public let isTruncated: Bool
}

final class BehaviorSequenceRecorder {
    static let shared = BehaviorSequenceRecorder()

    struct Device {
        var hardwareMachine: String
        var systemVersion: String
        var screenWidth: Double
        var screenHeight: Double
        var screenScale: Double
        var interfaceOrientation: String
    }

    private let maxTouches: Int
    private let maxMotions: Int
    private let lock = UnfairLock()
    private var active: BehaviorSequenceRecording?
    private var contactIDs: [ObjectIdentifier: Int] = [:]
    private var nextContactID = 0
    private var recordingWindow: ObjectIdentifier?
    private var latestTouch: TimeInterval?

    init(maxTouches: Int = 20_000, maxMotions: Int = 36_000) {
        self.maxTouches = maxTouches
        self.maxMotions = maxMotions
    }

    var isRecording: Bool { lock.withLock { active != nil } }

    func stats(uptime: TimeInterval) -> BehaviorRecordingStats? {
        lock.withLock {
            guard let session = active else { return nil }
            let frames = session.motions
            var rate: Double?
            var delta: Double?
            if let first = frames.first, let last = frames.last {
                let span = last.timestamp - first.timestamp
                if span > 0 { rate = Double(frames.count - 1) / span }
                delta = latestTouch.map { ($0 - last.timestamp) * 1_000 }
            }
            return BehaviorRecordingStats(
                elapsed: uptime - session.startedAt, touchCount: session.touches.count,
                motionCount: frames.count, lastMotionAge: frames.last.map { uptime - $0.timestamp },
                imuHz: rate, touchMinusImuMs: delta,
                isTruncated: session.isTruncated
            )
        }
    }

    func start(label: String, deviceTag: String, device: Device, uptime: TimeInterval,
               window: ObjectIdentifier? = nil, wallTime: Date = Date()) -> Bool {
        lock.withLock {
            let code = deviceTag.trimmingCharacters(in: .whitespacesAndNewlines)
            guard active == nil, !code.isEmpty, !label.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                return false
            }
            contactIDs = [:]
            recordingWindow = window
            nextContactID = 0
            latestTouch = nil
            active = BehaviorSequenceRecording(
                schemaVersion: BehaviorSequenceRecording.currentSchemaVersion,
                recordingID: UUID().uuidString,
                label: label,
                deviceCode: code,
                hardwareMachine: device.hardwareMachine,
                systemVersion: device.systemVersion,
                screenWidth: device.screenWidth,
                screenHeight: device.screenHeight,
                screenScale: device.screenScale,
                interfaceOrientation: device.interfaceOrientation,
                targetImuHz: MotionDecimator.targetImuHz,
                clockSource: "systemUptime",
                sessionStartWallTimeMs: Int64((wallTime.timeIntervalSince1970 * 1_000).rounded()),
                sessionStartMonotonicNs: Int64((uptime * 1_000_000_000).rounded()),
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
            recordingWindow = nil
            contactIDs = [:]
            latestTouch = nil
            return recording
        }
    }

    func recordTouch(
        contact: ObjectIdentifier,
        window: ObjectIdentifier? = nil,
        phase: BehaviorSequenceRecording.TouchPhase,
        timestamp: TimeInterval,
        x: Double,
        y: Double,
        force: Double,
        majorRadius: Double,
        maxForce: Double,
        radiusTolerance: Double
    ) {
        lock.withLock {
            guard window == recordingWindow, let start = active?.startedAt, timestamp >= start,
                  let count = active?.touches.count else { return }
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
            latestTouch = max(latestTouch ?? timestamp, timestamp)
            active?.touches.append(.init(
                timestamp: timestamp, touchId: contactID, phase: phase,
                x: x, y: y, force: force, maxForce: maxForce,
                majorRadius: majorRadius, radiusTolerance: radiusTolerance
            ))
        }
    }

    func recordMotion(_ event: BehaviorSequenceRecording.MotionEvent) {
        lock.withLock {
            // 旧会话或 20 Hz 队列中尚未送达的帧不能进入新会话。
            guard let start = active?.startedAt, event.timestamp >= start,
                  let count = active?.motions.count else { return }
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
    static let targetImuHz = Int(scoringRate) * recordingFactor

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
