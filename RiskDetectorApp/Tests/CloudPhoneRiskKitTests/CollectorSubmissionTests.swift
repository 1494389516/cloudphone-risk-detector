import CryptoKit
import XCTest
@testable import CloudPhoneRiskKit

private func makeTestReport() -> CPRiskReport {
    CPRiskReport(
        context: .fixture(),
        report: RiskScoreReport(score: 0, isHighRisk: false, signals: [], summary: "test")
    )
}

final class SecureEnvelopeV3Tests: XCTestCase {
    private let key = "unit-test-signing-key"
    private struct AttestFailure: Error {}

    private func makeDraft(
        signatureProvider: ((Data) throws -> String)? = nil,
        bindingMode: String = "plain_hmac_fallback_v1"
    ) -> CPRiskKit.SecureEnvelopeDraft {
        CPRiskKit.SecureEnvelopeDraft(
            payloadData: Data(#"{"score":10,"deviceID":"device"}"#.utf8),
            reportId: "report", sessionToken: "session", signingKey: key, keyId: "k1",
            fieldMapping: nil, trustLevel: .derived,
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
        let report = makeTestReport()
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
        let blank = Data(#"{"evidence_id":" ","report_id":"r"}"#.utf8)
        XCTAssertThrowsError(try CollectorClient.parseReceipt(blank, expectedReportID: "r"))
        let first = Data(#"{"evidence_id":"e","report_id":"r"}"#.utf8)
        XCTAssertFalse(try CollectorClient.parseReceipt(first, expectedReportID: "r").idempotentReplay)
        for value in [#""true""#, "0", "1", "null"] {
            let malformed = Data(#"{"evidence_id":"e","report_id":"r","idempotent_replay":\#(value)}"#.utf8)
            XCTAssertThrowsError(try CollectorClient.parseReceipt(malformed, expectedReportID: "r"), value)
        }
    }

    func testReportTimeoutReplaysSameBodyUnderBasePathOnlyOnce() async throws {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [ReportTransport.self]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        let context = GrpcReportContext(appId: "app", deviceId: "device", scene: "login")
        let envelope = try ReportEnvelope.create(
            payloadData: Data("{}".utf8), reportId: "r", sessionToken: "session", signingKey: "test",
            attestationKeyId: "key", attestationAssertion: Data([1]), reAttestationAssertion: Data([2]),
            trustLevel: .hardware, config: .init(signatureVersion: "v3", requireHardwareAttestation: true)
        )
        let expected = try envelope.toGrpcRequestBytes(context: context)
        for (prefix, status, attempts) in [("/risk/v1/", 200, 2), ("/risk/v1", 403, 1), ("", 408, 2)] {
            let url = try XCTUnwrap(URL(string: "https://collector.invalid" + prefix))
            let client = try CollectorClient(
                configuration: .init(baseURL: url, bearerToken: "test", context: context), session: session
            )
            ReportTransport.reset(status: status)
            do {
                let receipt = try await client.upload(envelope)
                XCTAssertEqual(status, 200)
                XCTAssertTrue(receipt.idempotentReplay)
            } catch CollectorClient.Error.rejected(let code) {
                XCTAssertEqual(code, 403)
                XCTAssertEqual(status, 403)
            } catch let error as URLError {
                XCTAssertEqual(status, 408)
                XCTAssertEqual(error.code, .timedOut)
            }
            let requests = ReportTransport.requests
            XCTAssertEqual(requests.count, attempts)
            for request in requests {
                XCTAssertEqual(request.url?.path, prefix.isEmpty ? "/reports" : "/risk/v1/reports")
                XCTAssertEqual(request.httpBody, expected)
            }
        }
    }

    func testSDKEntryRequiresHTTPSBeforeEnrollment() async throws {
        let report = makeTestReport()
        do {
            _ = try await CPRiskKit.shared.submitToCollector(
                report: report, collectorURL: XCTUnwrap(URL(string: "http://collector.invalid")),
                bearerToken: "test", appId: "app", sessionToken: "session", signingKey: "test-key"
            )
            XCTFail("Expected invalidConfiguration")
        } catch CollectorClient.Error.invalidConfiguration {}
    }
}

private final class ReportTransport: URLProtocol {
    private static let lock = NSLock()
    private static var recorded: [URLRequest] = []
    private static var status = 200

    static var requests: [URLRequest] { lock.withLock { recorded } }

    static func reset(status: Int) {
        lock.withLock {
            recorded = []
            self.status = status
        }
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        var captured = request
        if let stream = request.httpBodyStream {
            stream.open()
            defer { stream.close() }
            var bytes = [UInt8](repeating: 0, count: 4096)
            var body = Data()
            while true {
                let count = stream.read(&bytes, maxLength: bytes.count)
                guard count > 0 else { break }
                body.append(bytes, count: count)
            }
            captured.httpBody = body
        }
        let status = Self.lock.withLock {
            Self.recorded.append(captured)
            return Self.status == 200 && Self.recorded.count == 1 ? 408 : Self.status
        }
        if status == 408 {
            client?.urlProtocol(self, didFailWithError: URLError(.timedOut))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let receipt = Data(#"{"evidence_id":"e","report_id":"r","idempotent_replay":true}"#.utf8)
        client?.urlProtocol(self, didLoad: receipt)
        client?.urlProtocolDidFinishLoading(self)
    }
}
