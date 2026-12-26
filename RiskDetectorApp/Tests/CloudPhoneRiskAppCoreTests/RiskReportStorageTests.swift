import XCTest

@testable import CloudPhoneRiskAppCore
@_spi(AppCore) @testable import CloudPhoneRiskKit

final class RiskReportStorageTests: XCTestCase {
    private let fm = FileManager.default
    private var reports: URL!

    override func setUpWithError() throws {
        reports = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: reports, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try fm.removeItem(at: reports)
    }

    func testConcurrentSavesGetDistinctFilenames() {
        let lock = NSLock()
        var names = Set<String>()
        DispatchQueue.concurrentPerform(iterations: 200) { index in
            let name = CPRiskReportFile.filename(encrypted: index.isMultiple(of: 2))
            XCTAssertTrue(CPRiskReportFile.isReport(name), name)
            lock.withLock { _ = names.insert(name) }
        }
        XCTAssertEqual(names.count, 200)
    }

    func testRecognizesOnlyReportFilenames() {
        for name in ["risk-1.bin", "risk-2026-01-01T12:30:00Z.json", "risk-2026-01-01T12:30:00.000Z.bin"] {
            XCTAssertTrue(CPRiskReportFile.isReport(name), name)
        }
        for name in ["notes.txt", "risk-notes.json", "risk-1.bin.meta.json", "other.bin", "risk-1.bin\n"] {
            XCTAssertFalse(CPRiskReportFile.isReport(name), name)
        }
    }

    func testListReturnsOnlyReportsNewestFirst() throws {
        try write("risk-1.bin", modified: 1)
        try write("risk-2.json", modified: 2)
        try write("risk-1.bin.meta.json", modified: 3)
        try write("notes.txt", modified: 4)
        try fm.createDirectory(at: file("risk-3.bin"), withIntermediateDirectories: false)

        let listed = RiskReportStorage.list(in: reports)

        XCTAssertEqual(listed.map(\.filename), ["risk-2.json", "risk-1.bin"])
        XCTAssertEqual(listed.map(\.isEncrypted), [false, true])
    }

    func testDeleteRemovesReportAndItsSummaryOnly() throws {
        for name in ["risk-1.bin", "risk-1.bin.meta.json", "risk-2.bin", "risk-2.bin.meta.json"] {
            try write(name)
        }

        XCTAssertTrue(RiskReportStorage.delete(atPath: file("risk-1.bin").path))

        XCTAssertEqual(try names(), ["risk-2.bin", "risk-2.bin.meta.json"])
        XCTAssertFalse(RiskReportStorage.delete(atPath: file("risk-1.bin").path))
    }

    func testDeleteAllKeepsUnrelatedFiles() throws {
        for name in ["risk-1.bin", "risk-1.bin.meta.json", "notes.txt", "other.bin.meta.json"] {
            try write(name)
        }
        try fm.createDirectory(at: file("risk-2.bin"), withIntermediateDirectories: false)
        try fm.createSymbolicLink(at: file("risk-3.bin"), withDestinationURL: file("notes.txt"))

        RiskReportStorage.deleteAll(in: reports)

        XCTAssertEqual(try names(), ["notes.txt", "other.bin.meta.json", "risk-2.bin", "risk-3.bin"])
    }

    func testDeleteAllRemovesOrphanedSummaries() throws {
        try write("risk-1.bin.meta.json")
        XCTAssertTrue(RiskReportStorage.list(in: reports).isEmpty)
        XCTAssertEqual(RiskReportStorage.orphanedSummaries(in: reports).count, 1)

        RiskReportStorage.deleteAll(in: reports)

        XCTAssertTrue(RiskReportStorage.orphanedSummaries(in: reports).isEmpty)
        XCTAssertEqual(try names(), [])
    }

    func testRetentionCountsReportsNotSummaries() throws {
        for index in 1...3 {
            try write("risk-\(index).bin", modified: Double(index))
            try write("risk-\(index).bin.meta.json", modified: Double(index))
        }
        try write("notes.txt", modified: 0)

        try CPRiskReportFile.enforceRetention(in: reports, maxFiles: 3)
        XCTAssertEqual(RiskReportStorage.list(in: reports).count, 3)

        try CPRiskReportFile.enforceRetention(in: reports, maxFiles: 2)
        XCTAssertEqual(
            try names(),
            ["notes.txt", "risk-2.bin", "risk-2.bin.meta.json", "risk-3.bin", "risk-3.bin.meta.json"]
        )
    }

    func testSaveKeepsNewReportAfterClockRollback() throws {
        try write("risk-1.bin", modified: Date().timeIntervalSince1970 + 3600)
        try write("risk-1.bin.meta.json")

        let saved = try CPRiskReportFile.save(Data([1]), encrypted: true, in: reports, maxFiles: 1)

        XCTAssertEqual(try names(), [saved.lastPathComponent])
        XCTAssertEqual(try Data(contentsOf: saved), Data([1]))
    }

    func testRepeatedSavesEnforceLimitOnEveryWrite() throws {
        for index in 1...3 {
            let saved = try CPRiskReportFile.save(Data([UInt8(index)]), encrypted: true, in: reports, maxFiles: 1)
            XCTAssertEqual(try names(), [saved.lastPathComponent])
        }
    }

    func testRetentionIsDisabledForNonPositiveLimit() throws {
        try write("risk-1.bin")
        try CPRiskReportFile.enforceRetention(in: reports, maxFiles: 0)
        XCTAssertEqual(try names(), ["risk-1.bin"])
    }

    private func file(_ name: String) -> URL {
        reports.appendingPathComponent(name)
    }

    private func write(_ name: String, modified: Double = 1) throws {
        try Data("{}".utf8).write(to: file(name))
        try fm.setAttributes(
            [.modificationDate: Date(timeIntervalSince1970: modified)], ofItemAtPath: file(name).path)
    }

    private func names() throws -> [String] {
        try fm.contentsOfDirectory(atPath: reports.path).sorted()
    }
}
