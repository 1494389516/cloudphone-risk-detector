import CryptoKit
import XCTest
@testable import CloudPhoneRiskKit

final class SecureEnvelopeV3Tests: XCTestCase {
    private let key = "unit-test-signing-key"
    private struct AttestFailure: Error {}

    private func makeDraft(
        mapping: PayloadFieldMapping? = nil,
        signatureProvider: ((Data) throws -> String)? = nil,
        bindingMode: String = "plain_hmac_fallback_v1"
    ) -> CPRiskKit.SecureEnvelopeDraft {
        CPRiskKit.SecureEnvelopeDraft(
            payloadData: Data(#"{"score":10,"deviceID":"device"}"#.utf8),
            reportId: "report", sessionToken: "session", signingKey: key, keyId: "k1",
            fieldMapping: mapping, trustLevel: .derived,
            signatureProvider: signatureProvider, bindingMode: bindingMode
        )
    }

    private func tampered(_ envelope: ReportEnvelope, _ field: String, _ value: Any?) throws -> ReportEnvelope {
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: envelope.toJSONData()) as? [String: Any])
        XCTAssertNotNil(object[field], field)
        object[field] = value
        return try ReportEnvelope.fromJSON(JSONSerialization.data(withJSONObject: object))
    }

    func testPublicBuilderSignsV3WithoutArmor() throws {
        let report = CPRiskReport(
            context: TestFixtures.makeRiskContext(),
            report: RiskScoreReport(score: 0, isHighRisk: false, signals: [], summary: "test")
        )
        let envelope = try CPRiskKit.shared.buildSecureReportEnvelope(
            report: report, sessionToken: "session", signingKey: key, requireArmor: false)
        XCTAssertEqual(envelope.sigVer, "v3")
        XCTAssertTrue(envelope.verifySignature(key))
        XCTAssertFalse(envelope.verifySignature("wrong-key"))
        XCTAssertThrowsError(try CPRiskKit.shared.buildSecureReportEnvelope(
            report: report, sessionToken: "session", signingKey: key,
            attestationKeyId: "attest-key", requireArmor: false))
    }

    func testAttestationIsSignedAndTamperingBreaksSignature() async throws {
        var challenges: [Data] = []
        let draft = makeDraft()
        let result = try await CPRiskKit.signWithAttestation(
            draft: draft, reAttestationChallenge: Data("challenge".utf8)
        ) { data in
            challenges.append(data)
            return ("attest-key", Data("assertion-\(challenges.count)".utf8))
        }
        let envelope = result.envelope
        XCTAssertEqual(challenges, [Data(try envelope.canonicalPayloadString().utf8), Data("challenge".utf8)])
        XCTAssertTrue(result.attestationRefreshed)
        XCTAssertEqual(envelope.trustLevel, .hardware)
        XCTAssertTrue(envelope.hasHardwareAttestation)
        XCTAssertTrue(envelope.verifySignature(key))

        for field in ["aa", "ra"] {
            XCTAssertFalse(try tampered(envelope, field, Data("forged".utf8).base64EncodedString()).verifySignature(key), field)
            XCTAssertFalse(try tampered(envelope, field, nil).verifySignature(key), field)
        }
        XCTAssertFalse(try tampered(envelope, "tl", "degraded").verifySignature(key))
    }

    func testReAttestationFailureKeepsReportButDegradesTrust() async throws {
        var calls = 0
        let result = try await CPRiskKit.signWithAttestation(
            draft: makeDraft(), reAttestationChallenge: Data("challenge".utf8)
        ) { _ in
            calls += 1
            if calls == 2 { throw AttestFailure() }
            return ("attest-key", Data("assertion".utf8))
        }
        XCTAssertFalse(result.attestationRefreshed)
        XCTAssertNil(result.envelope.reAttestationAssertion)
        XCTAssertEqual(result.envelope.trustLevel, .degraded)
        XCTAssertTrue(result.envelope.verifySignature(key))
    }

    func testPrimaryAttestationFailureThrows() async {
        do {
            _ = try await CPRiskKit.signWithAttestation(draft: makeDraft(), reAttestationChallenge: nil) { _ in
                throw AttestFailure()
            }
            XCTFail("expected failure")
        } catch { XCTAssertTrue(error is AttestFailure) }
    }

    func testArmorModeUsesProviderAndRejectsBaseKey() throws {
        let envelope = try makeDraft(
            signatureProvider: { Data(SHA256.hash(data: $0)).base64EncodedString() },
            bindingMode: "armor_request_binding_sha256_v1"
        ).signed()
        XCTAssertEqual(envelope.sigVer, "v3")
        XCTAssertTrue(envelope.usesArmorDerivedKey)
        XCTAssertTrue(envelope.materialBindingObservation().isConsistent)
        XCTAssertFalse(envelope.verifySignature(key))
        guard case .success = envelope.validate(
            signatureValidator: { Data(SHA256.hash(data: $0)).base64EncodedString() == $1 }
        ) else { return XCTFail("armor signature should validate") }
        XCTAssertFalse(try makeDraft().signed().usesArmorDerivedKey)
    }
}
