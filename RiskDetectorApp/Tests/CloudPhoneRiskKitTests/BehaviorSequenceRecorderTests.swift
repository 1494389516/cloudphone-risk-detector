import XCTest
@testable import CloudPhoneRiskKit

final class BehaviorSequenceRecorderTests: XCTestCase {
    private final class Contact {}

    private let device = BehaviorSequenceRecorder.Device(
        hardwareMachine: "iPhone15,3", systemVersion: "17.0", screenWidth: 393, screenHeight: 852,
        screenScale: 3, interfaceOrientation: "portrait"
    )

    private func touch(
        _ recorder: BehaviorSequenceRecorder, _ contact: Contact,
        _ phase: BehaviorSequenceRecording.TouchPhase, at time: TimeInterval
    ) {
        recorder.recordTouch(
            contact: ObjectIdentifier(contact), phase: phase, timestamp: time,
            x: 10, y: 20, force: 0.5, majorRadius: 8, maxForce: 2, radiusTolerance: 1.5
        )
    }

    func testRecorderIgnoresInactiveTouchesAndDuplicateStarts() throws {
        let recorder = BehaviorSequenceRecorder()
        touch(recorder, Contact(), .began, at: 1)
        XCTAssertNil(recorder.stop(uptime: 2))

        XCTAssertTrue(recorder.start(label: "human", deviceTag: "a", device: device, uptime: 3))
        XCTAssertFalse(recorder.start(label: "auto_clicker", deviceTag: "b", device: device, uptime: 4))
        let recording = try XCTUnwrap(recorder.stop(uptime: 5))
        XCTAssertEqual(recording.label, "human")
        XCTAssertTrue(recording.touches.isEmpty)
        XCTAssertNil(recorder.stop(uptime: 6))
    }

    func testSeparatesFingersAndReusedTouchObjects() {
        let recorder = BehaviorSequenceRecorder()
        let first = Contact(), second = Contact(), alreadyDown = Contact()
        _ = recorder.start(label: "human", deviceTag: "a", device: device, uptime: 1)
        touch(recorder, alreadyDown, .moved, at: 1)
        touch(recorder, first, .began, at: 2)
        touch(recorder, second, .began, at: 3)
        touch(recorder, first, .ended, at: 4)
        touch(recorder, first, .began, at: 5)
        XCTAssertEqual(recorder.stop(uptime: 6)?.touches.map(\.contactID), [0, 1, 0, 2])
    }

    func testWindowScopeResetsBetweenSessions() throws {
        let recorder = BehaviorSequenceRecorder()
        let first = Contact(), other = Contact(), finger = Contact()
        for window in [first, other] {
            XCTAssertTrue(recorder.start(label: "human", deviceTag: "a", device: device, uptime: 1,
                                         window: ObjectIdentifier(window)))
            for source in [other, first] {
                recorder.recordTouch(contact: ObjectIdentifier(finger), window: ObjectIdentifier(source),
                                     phase: .began, timestamp: 2, x: source === first ? 1 : 2, y: 10,
                                     force: 0, majorRadius: 4, maxForce: 0, radiusTolerance: 1)
            }
            let recording = try XCTUnwrap(recorder.stop(uptime: 3))
            XCTAssertEqual(recording.touches.map(\.x), [window === first ? 1 : 2])
        }
    }

    func testMarksTruncationAtLimit() {
        let recorder = BehaviorSequenceRecorder(maxTouches: 1, maxMotions: 1)
        let contact = Contact()
        _ = recorder.start(label: "human", deviceTag: "a", device: device, uptime: 1)
        touch(recorder, contact, .began, at: 2)
        touch(recorder, contact, .ended, at: 3)
        let recording = recorder.stop(uptime: 4)
        XCTAssertEqual(recording?.touches.count, 1)
        XCTAssertEqual(recording?.isTruncated, true)
    }

    func testExportRoundTrips() throws {
        let recorder = BehaviorSequenceRecorder()
        _ = recorder.start(label: "human", deviceTag: " a ", device: device, uptime: 1.25,
                           wallTime: Date(timeIntervalSince1970: 1_700_000_000))
        touch(recorder, Contact(), .began, at: 2)
        recorder.recordMotion(.init(
            timestamp: 2, accelerationX: 0.1, accelerationY: 0.2, accelerationZ: 0.3,
            rotationX: 1, rotationY: 2, rotationZ: 3, gravityX: 0, gravityY: 0, gravityZ: -1
        ))
        let recording = try XCTUnwrap(recorder.stop(uptime: 3))
        XCTAssertEqual(try JSONDecoder().decode(BehaviorSequenceRecording.self, from: recording.jsonData()), recording)
        XCTAssertEqual(recording.motions.count, 1)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: recording.jsonData()) as? [String: Any])
        XCTAssertEqual(json["schemaVersion"] as? Int, 2)
        XCTAssertEqual(json["deviceCode"] as? String, "a")
        XCTAssertEqual(json["screenScale"] as? Double, 3)
        XCTAssertEqual(json["interfaceOrientation"] as? String, "portrait")
        XCTAssertEqual(json["targetImuHz"] as? Int, 60)
        XCTAssertEqual(json["sessionStartWallTimeMs"] as? Int64, 1_700_000_000_000)
        XCTAssertEqual(json["sessionStartMonotonicNs"] as? Int64, 1_250_000_000)
        XCTAssertEqual(json["clockSource"] as? String, "systemUptime")
        let event = try XCTUnwrap((json["touches"] as? [[String: Any]])?.first)
        XCTAssertEqual(event["touchId"] as? Int, 0)
        XCTAssertEqual(event["maxForce"] as? Double, 2)
        XCTAssertEqual(event["radiusTolerance"] as? Double, 1.5)
    }

    func testContinuousMotionAndNonDestructiveHUD() throws {
        let recorder = BehaviorSequenceRecorder()
        let contact = Contact()
        XCTAssertNil(recorder.stats(uptime: 9))
        XCTAssertFalse(recorder.start(label: "human", deviceTag: " ", device: device, uptime: 10))
        XCTAssertTrue(recorder.start(label: "human", deviceTag: "a", device: device, uptime: 10))
        touch(recorder, contact, .began, at: 9)
        for i in -1...60 {
            if i == 30 {
                XCTAssertNil(recorder.stats(uptime: 10.5)?.touchMinusImuMs)
                touch(recorder, contact, .began, at: 10.5)
                touch(recorder, contact, .cancelled, at: 10.51)
            }
            recorder.recordMotion(.init(
                timestamp: 10 + Double(i) / 60, accelerationX: 0.1, accelerationY: 0.2, accelerationZ: 0.3,
                rotationX: 1, rotationY: 2, rotationZ: 3, gravityX: 0, gravityY: 0, gravityZ: -1
            ))
        }
        let stats = try XCTUnwrap(recorder.stats(uptime: 11))
        XCTAssertEqual(stats.elapsed, 1)
        XCTAssertEqual(stats.touchCount, 2)
        XCTAssertEqual(stats.motionCount, 61)
        XCTAssertEqual(stats.imuHz, 60)
        XCTAssertEqual(recorder.stats(uptime: 12)?.lastMotionAge, 1)
        XCTAssertEqual(try XCTUnwrap(stats.touchMinusImuMs), -490, accuracy: 0.001)
        let recording = try XCTUnwrap(recorder.stop(uptime: 11))
        XCTAssertEqual(recording.motions.count, 61)
        XCTAssertEqual(recording.touches.map(\.touchId), [0, 0])
        XCTAssertNil(recorder.stats(uptime: 12))
    }

    func testScoringRateIsUnchangedWhileRecording() {
        var decimator = MotionDecimator()
        XCTAssertEqual((0..<6).filter { _ in decimator.shouldScore() }.count, 6)
        decimator.setRecording(true)
        XCTAssertEqual((0..<60).filter { _ in decimator.shouldScore() }.count, 20)
        decimator.setRecording(false)
        XCTAssertEqual((0..<6).filter { _ in decimator.shouldScore() }.count, 6)
    }
}
