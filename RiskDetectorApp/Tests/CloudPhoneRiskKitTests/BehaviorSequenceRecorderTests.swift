import XCTest
@testable import CloudPhoneRiskKit

final class BehaviorSequenceRecorderTests: XCTestCase {
    private final class Contact {}

    private let device = BehaviorSequenceRecorder.Device(
        hardwareMachine: "iPhone15,3", systemVersion: "17.0", screenWidth: 393, screenHeight: 852
    )

    private func touch(
        _ recorder: BehaviorSequenceRecorder, _ contact: Contact,
        _ phase: BehaviorSequenceRecording.TouchPhase, at time: TimeInterval
    ) {
        recorder.recordTouch(
            contact: ObjectIdentifier(contact), phase: phase, timestamp: time,
            x: 10, y: 20, force: 0.5, majorRadius: 8
        )
    }

    func testRecordsNothingUntilStarted() {
        let recorder = BehaviorSequenceRecorder()
        touch(recorder, Contact(), .began, at: 1)
        XCTAssertNil(recorder.stop(uptime: 2))
    }

    func testSecondStartDoesNotReplaceActiveRecording() {
        let recorder = BehaviorSequenceRecorder()
        XCTAssertTrue(recorder.start(label: "human", deviceTag: "a", device: device, uptime: 1))
        XCTAssertFalse(recorder.start(label: "auto_clicker", deviceTag: "b", device: device, uptime: 2))
        XCTAssertEqual(recorder.stop(uptime: 3)?.label, "human")
        XCTAssertNil(recorder.stop(uptime: 4))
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
        _ = recorder.start(label: "human", deviceTag: "a", device: device, uptime: 1)
        touch(recorder, Contact(), .began, at: 2)
        recorder.recordMotion(.init(
            timestamp: 2, accelerationX: 0.1, accelerationY: 0.2, accelerationZ: 0.3,
            rotationX: 1, rotationY: 2, rotationZ: 3, gravityX: 0, gravityY: 0, gravityZ: -1
        ))
        let recording = try XCTUnwrap(recorder.stop(uptime: 3))
        XCTAssertEqual(try JSONDecoder().decode(BehaviorSequenceRecording.self, from: recording.jsonData()), recording)
        XCTAssertEqual(recording.motions.count, 1)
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
