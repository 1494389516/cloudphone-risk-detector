import CryptoKit
import XCTest
@testable import CloudPhoneRiskKit

final class CollectorSubmissionTests: XCTestCase {
    func testEnrolledKeySignsMappedPayloadAndChallengeBeforeUpload() async throws {
        let enrolled = expectation(description: "Key enrolled")
        let challenged = expectation(description: "Assertion challenge issued")
        let submitted = expectation(description: "Report submitted")
        let challenge = Data(repeating: 7, count: 32)
        var hashes: [Data] = []
        let device = AppAttestSigner.CollectorAttestation(
            resolveKey: {
                enrolled.fulfill()
                return "attest-key"
            },
            generateAssertion: { key, digest in
                XCTAssertEqual(key, "attest-key")
                hashes.append(digest)
                return Data([UInt8(hashes.count)])
            }
        )
        try await AppAttestSigner.submitCollectorReport(
            payloadData: Data(#"{"score":10}"#.utf8),
            reportId: "report", sessionToken: "session", signingKey: "test-key", keyId: "k1",
            fieldMapping: .init(version: "m1", mappings: ["score": "s"]),
            attestation: device,
            challenge: {
                challenged.fulfill()
                return .init(id: "fresh", bytes: challenge)
            },
            submit: { envelope in
                let context = GrpcReportContext(appId: "app", deviceId: "device", scene: "payment")
                let body = try envelope.toGrpcRequestBytes(context: context)
                let wire = try XCTUnwrap(JSONSerialization.jsonObject(with: body) as? [String: Any])
                let encoded = try XCTUnwrap(wire["payload_json"] as? String)
                let payload = try XCTUnwrap(Data(base64Encoded: encoded))
                XCTAssertEqual(String(decoding: payload, as: UTF8.self), #"{"s":10}"#)
                XCTAssertEqual(hashes, [Data(SHA256.hash(data: payload)), Data(SHA256.hash(data: challenge))])
                XCTAssertEqual(wire["field_mapping_version"] as? String, "m1")
                XCTAssertEqual(wire["sig_ver"] as? String, "v3")
                XCTAssertEqual(wire["binding_mode"] as? String, "self_reported_fields_bound_v3")
                XCTAssertEqual(wire["attestation_assertion"] as? String, "AQ==")
                XCTAssertEqual(wire["re_attestation_assertion"] as? String, "Ag==")
                XCTAssertEqual(wire["trust_level"] as? String, "hardware")
                XCTAssertTrue(envelope.verifySignature("test-key"))
                submitted.fulfill()
            }
        )
        await fulfillment(of: [enrolled, challenged, submitted], timeout: 1, enforceOrder: true)
    }

    func testUnsupportedDeviceDoesNotRequestChallengeOrUpload() async throws {
        do {
            try await AppAttestSigner.submitCollectorReport(
                payloadData: Data("{}".utf8),
                reportId: "report", sessionToken: "session", signingKey: "test-key", keyId: "k1",
                fieldMapping: nil,
                attestation: .init(
                    resolveKey: { throw AppAttestSigner.AppAttestError.hardwareTrustUnsupported },
                    generateAssertion: { _, _ in
                        XCTFail("Unexpected assertion")
                        return Data()
                    }
                ),
                challenge: {
                    XCTFail("Unexpected challenge")
                    return .init(id: "fresh", bytes: Data(repeating: 1, count: 32))
                },
                submit: { _ in XCTFail("Unexpected upload") }
            )
            XCTFail("Expected hardwareTrustUnsupported")
        } catch AppAttestSigner.AppAttestError.hardwareTrustUnsupported {}
    }

    func testMissingFreshAssertionCannotFallBackToLocalEnvelope() async throws {
        var calls = 0
        do {
            try await AppAttestSigner.submitCollectorReport(
                payloadData: Data("{}".utf8),
                reportId: "report", sessionToken: "session", signingKey: "test-key", keyId: "k1",
                fieldMapping: nil,
                attestation: .init(
                    resolveKey: { "attest-key" },
                    generateAssertion: { _, _ in
                        calls += 1
                        return calls == 1 ? Data([1]) : Data()
                    }
                ),
                challenge: { .init(id: "fresh", bytes: Data(repeating: 1, count: 32)) },
                submit: { _ in XCTFail("Unexpected upload") }
            )
            XCTFail("Expected attestationIncomplete")
        } catch ReportEnvelope.ReportEnvelopeError.attestationIncomplete {
            XCTAssertEqual(calls, 2)
        }
    }

    func testReceiptMustMatchSubmittedReportEvenForReplay() throws {
        let body = Data(#"{"evidence_id":"e","report_id":"r","idempotent_replay":true}"#.utf8)
        let receipt = try CollectorClient.parseReceipt(body, expectedReportID: "r")
        XCTAssertTrue(receipt.idempotentReplay)
        XCTAssertEqual(receipt.evidenceID, "e")
        XCTAssertThrowsError(try CollectorClient.parseReceipt(body, expectedReportID: "other"))
    }

    func testSDKEntryRequiresHTTPSBeforeEnrollment() async throws {
        let report = CPRiskReport(
            context: TestFixtures.makeRiskContext(),
            report: RiskScoreReport(score: 0, isHighRisk: false, signals: [], summary: "test")
        )
        do {
            _ = try await CPRiskKit.shared.submitToCollector(
                report: report, collectorURL: XCTUnwrap(URL(string: "http://collector.invalid")),
                bearerToken: "test", appId: "app", sessionToken: "session", signingKey: "test-key"
            )
            XCTFail("Expected invalidConfiguration")
        } catch CollectorClient.Error.invalidConfiguration {}
    }
}
