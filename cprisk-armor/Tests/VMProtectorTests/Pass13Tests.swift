import Foundation
import MachOKit
@testable import VMProtector
import XCTest

final class Pass13Tests: XCTestCase {
    private let lifter = ARM64Lifter()
    private let nop: UInt32 = 0xD503201F
    private let ret: UInt32 = 0xD65F03C0

    private func bytes(_ words: [UInt32]) -> Data {
        words.map(\.littleEndian).withUnsafeBytes { Data($0) }
    }

    func testSignedBranchAndCallOffsets() {
        // nop; b -4; bl -8; b +4; ret
        let code = lifter.lift(bytes: bytes([nop, 0x17FFFFFF, 0x97FFFFFE, 0x14000001, ret]))
        XCTAssertEqual(code.map(\.op), [.nop, .branchRel, .call, .branchRel, .ret])
        XCTAssertEqual(code.map { Int64(bitPattern: $0.immediate) }, [0, -9, -18, 9, 0])
    }

    func testCompareAndBranchBothWidthsAndPolarities() {
        let branches: [UInt32] = [0xB4000080, 0xB5000060, 0x34000040, 0x35000020]
        let code = lifter.lift(bytes: bytes(branches + [ret]))
        XCTAssertEqual(code.dropLast().map(\.op), Array(repeating: .branchCond, count: 4))
        XCTAssertEqual(code.dropLast().map(\.immediate), branches.map(UInt64.init))
    }

    func testUnsupportedConditionsAreNotSentToBranchHandler() {
        // cmp x0, #0; tbz x0, #0, +8; tbnz x0, #0, +4; ret
        let code = lifter.lift(bytes: bytes([0xF100001F, 0x36000040, 0x37000020, ret]))
        XCTAssertEqual(code.map(\.op), [.rawRegion, .rawRegion, .rawRegion, .ret])
        XCTAssertEqual(code.dropLast().map(\.rawCategory), [.other, .branchTest, .branchTest])
    }

    func testBranchDistancesSurviveBothKindsOfFusion() {
        // adrp/add and add/lslv are both fusible in straight-line code.
        let pairs: [UInt32] = [0x90000000, 0x91004000, 0x91000400, 0x9AC12000]
        let linear = lifter.lift(bytes: bytes(pairs + [ret]))
        XCTAssertEqual(linear.map(\.op), [.adrAdd, .addRolAcc, .ret])
        for branch: UInt32 in [0x14000005, 0x94000005, 0xB40000A0, 0x540000A0] {
            let code = lifter.lift(bytes: bytes([branch] + pairs + [ret]))
            XCTAssertEqual(code.firstIndex { $0.op == .ret }, 5)
        }
        let backward = lifter.lift(bytes: bytes(pairs + [0x17FFFFFC, ret]))
        XCTAssertEqual(backward.firstIndex { $0.op == .branchRel }, 4)
    }

    func testPrologueRespectsExplicitLimitEvenAcrossFusedPair() {
        let code = lifter.liftPrologue(bytes: bytes([0x90000000, 0x91004000, ret]), maxInstructions: 1)
        XCTAssertEqual(code, [VMInstruction(op: .adrAdd, immediate: 0x90000000), VMInstruction(op: .halt)])
        XCTAssertEqual(lifter.liftPrologue(bytes: bytes([ret, nop, ret])).map(\.op), [.ret])
    }

    func testBundledPoliciesRejectNativeReplacement() throws {
        let repo = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        for name in ["vmp_policy.yaml", "vmp_policy_appstore_safe.yaml"] {
            let url = repo.appendingPathComponent("RiskDetectorApp").appendingPathComponent(name)
            let policy = try VMPolicyConfig.parseStrict(String(contentsOf: url, encoding: .utf8))
            XCTAssertFalse(policy.full.isEmpty)
            XCTAssertThrowsError(try policy.validateNativeReplacementSupport())
        }
    }

    func testCLIDisabledPassFailsBeforeWritingOutput() throws {
        let executable = Bundle(for: Self.self).bundleURL.deletingLastPathComponent()
            .appendingPathComponent("cprisk-armor")
        let output = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: output) }
        for flags in [["--pass13"], ["--all"], ["--pass13", "--safety-profile", "appstore-safe"]] {
            let process = Process()
            let errors = Pipe()
            process.executableURL = executable
            process.arguments = ["--input", executable.path, "--output", output.path] + flags
            process.standardError = errors
            try process.run()
            let message = errors.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            XCTAssertEqual(process.terminationStatus, 1)
            XCTAssertTrue(String(decoding: message, as: UTF8.self).contains("Pass 13 native replacement is disabled"))
            XCTAssertFalse(FileManager.default.fileExists(atPath: output.path))
        }
    }

    func testExternalTargetsRemainRawMetadata() {
        // bl -4; b +16; cbnz x0, -8; b.eq +8; ret
        let words: [UInt32] = [0x97FFFFFF, 0x14000004, 0xB5FFFFC0, 0x54000040, ret]
        let code = lifter.liftSymbol(bytes: bytes(words), fuseAddRolAcc: true)
        XCTAssertEqual(code.map(\.op), [.rawRegion, .rawRegion, .branchCond, .rawRegion, .ret])
        XCTAssertEqual(code.dropLast().map(\.immediate), words.dropLast().map(UInt64.init))
    }

    func testPartialPassReadsWholeSymbolAndPreservesNativeCode() throws {
        try checkPartialPass(bytecodeCapacity: 4096)
    }

    func testFailedBytecodeWriteRestoresDispatchSection() throws {
        try checkPartialPass(bytecodeCapacity: 128)
    }

    func testInlineLiteralIsNotDecodedAsReturn() throws {
        try checkPartialPass(bytecodeCapacity: 4096, inlineData: true)
    }

    private func checkPartialPass(bytecodeCapacity: Int, inlineData: Bool = false) throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let source = dir.appendingPathComponent("fixture.s")
        let binary = dir.appendingPathComponent("fixture")
        let policy = dir.appendingPathComponent("policy.yaml")
        try """
        .text
        .p2align 2
        .globl _main
        _main:
            cbz x0, Lsecond
            mov x0, #1
            ret
            \(inlineData ? ".data_region\n.long 0xd65f03c0\n.end_data_region" : "")
        Lsecond:
            .rept 70
            nop
            .endr
            mov x0, #2
            ret
        .globl _after
        _after:
            ret
        .section __DATA,__swift5_mdvrt
            .space 4096
        .section __DATA,__swift5_mdirt
            .space \(bytecodeCapacity)
        .section __DATA,__fixture
            .space 8
        """.write(to: source, atomically: true, encoding: .utf8)
        let clang = Process()
        clang.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        clang.arguments = ["--sdk", "macosx", "clang", "-arch", "arm64", source.path, "-o", binary.path]
        try clang.run()
        clang.waitUntilExit()
        XCTAssertEqual(clang.terminationStatus, 0)

        let file = try MachOFile(url: binary)
        let text = try XCTUnwrap(file.section(segment: "__TEXT", section: "__text"))
        if inlineData {
            // ld-prime can discard .data_region when linking the executable.
            // Supply the missing entry for the literal immediately after RET.
            let command = try XCTUnwrap(file.loadCommands.first { $0.cmd == LoadCommand.LC_DATA_IN_CODE })
            let offset = Int(command.offset)
            if try file.readUInt32(at: offset + 12) == 0 {
                let table = try XCTUnwrap(file.section(segment: "__DATA", section: "__fixture"))
                let main = try XCTUnwrap(file.readSymbols().first { $0.name == "_main" })
                let entry = try XCTUnwrap(file.fileOffset(forVMAddress: main.nlist.n_value))
                try file.writeUInt32(UInt32(entry) + 12, at: Int(table.offset))
                try file.writeUInt32(0x00010004, at: Int(table.offset) + 4) // length 4, DICE_KIND_DATA
                try file.writeUInt32(table.offset, at: offset + 8)
                try file.writeUInt32(8, at: offset + 12)
            }
        }
        let original = file.data
        let pass = VMProtectorPass(policyFilePath: policy.path)
        let config = PassConfig(buildSeed: 42)
        try "version: 1\nfunctions:\n  full:\n    - _main\n".write(to: policy, atomically: true, encoding: .utf8)
        XCTAssertThrowsError(try pass.execute(on: file, config: config))
        XCTAssertEqual(file.data, original)

        try """
        version: 1
        hardening:
          dispatch_table_keystream: false
        functions:
          partial:
            - _main
        """.write(to: policy, atomically: true, encoding: .utf8)
        if bytecodeCapacity < 75 * 9 {
            XCTAssertThrowsError(try pass.execute(on: file, config: config)) { error in
                XCTAssertTrue(String(describing: error).contains("too small"))
            }
            XCTAssertEqual(file.data, original)
            return
        }
        let result = try pass.execute(on: file, config: config)
        if inlineData {
            XCTAssertEqual(result.metrics["vmp.unresolved"], 1)
            XCTAssertEqual(result.metrics["vmp.partial_emitted"], 0)
            XCTAssertTrue(result.details.contains { $0.contains("LC_DATA_IN_CODE") })
            XCTAssertTrue(file.data == original)
            return
        }
        XCTAssertEqual(result.metrics["vmp.partial_emitted"], 1)
        XCTAssertEqual(result.metrics["vmp.full_patched"], 0)
        XCTAssertEqual(try text.readContent(from: file.data), try text.readContent(from: original))
        let dispatch = try XCTUnwrap(file.section(segment: "__DATA", section: VMBytecodeFormat.dispatchSection))
        let bytecode = try XCTUnwrap(file.section(segment: "__DATA", section: VMBytecodeFormat.bytecodeSection))
        let ops = try XCTUnwrap(VMBytecodeEmitter.decodeEntryLogicalOps(
            bytecodePayload: bytecode.readContent(from: file.data),
            dispatchPayload: dispatch.readContent(from: file.data),
            entryIndex: 0
        ))
        XCTAssertEqual(ops.count, 75)
        XCTAssertEqual(ops.prefix(3), [.branchCond, .movWide, .ret])
        XCTAssertEqual(ops.suffix(2), [.movWide, .ret])
    }
}
