> 2026-10-04：按维护者要求移除仓库中的单元测试、差分/回归测试源码、测试运行脚本及对应测试 CI。下文测试命令和结果作为历史记录保留；需要复现时请使用删除前的提交 `16543b971eaeb247e8720f8aa927d45fe97e90c0`。代码生成、CPSV 布局生成和发布证据校验工具仍保留。

# Fusion contract migration — C01 C02 C03 C05 C06 G05

Baseline SDK: `6aeaf6783247258eba3f516efebd006561d4471c`.

`report-upload.schema.json` freezes the active **HTTP JSON** wire format. It is
not ProtoJSON and not a binary gRPC message: snake_case keys, numeric Unix
milliseconds, base64 bytes, `trust_level` restricted to the enum
`hardware` / `derived` / `degraded` (unknown values are rejected by
`validate_upload`, fail-closed; a future level needs a contract update).
The historical `cprisk.v1` documentation proto is read-only legacy reference.
The active `cloudphone.risk.v1` proto has additive proof/context fields; generated
Swift protobuf transport is a separate pending migration, not claimed complete.
`kind` and `contract_version` are new HTTP discriminator fields; collectors must
upgrade their allow-list before client rollout. Existing signatures are unchanged.

SDK reports, authenticated business events and decision requests have separate
schemas. A decision request references evidence; it does not forward SDK payloads
into an LLM. Challenge is a distinct action; no review translation is defined.

## Verification

Test suites and dedicated fixtures were removed at the maintainer's request.
`contracts/fixtures/wire_vectors.json` is a regenerable reference-vector file
produced by `contracts/generate_wire_vectors.py` (test key via
`CPRISK_WIRE_VECTOR_KEY_HEX`), not a restored test suite.
The remaining CI checks generated contract consistency and builds the SDK/armor tools:

```sh
python3 contracts/generate.py --check
swift build --package-path RiskDetectorApp
swift build --package-path cprisk-armor
```

These are build checks, not transport, cryptographic or behavioral regression tests.
The SDK transmits its already-canonical signed bytes. Python validates JSON syntax
and consumes those exact bytes; it does not reproduce Foundation number formatting.
The verifier remains one component of the Collector acceptance gate, not an
authentication or replay store.

The SDK's historical MAC is CPRisk-MAC (`legacy_cprisk_mac` in
`report_contract.py`), which uses non-standard pads 0x6D/0xA3, NOT standard
HMAC-SHA256 (0x36/0x5C). Its output is not interchangeable with standard HMAC
and must never be verified with a standard HMAC implementation. This patch
preserves that existing signature protocol. A cryptographic migration needs its
own version: negotiate a contract/protocol version that uses standard HMAC,
do not silently change the pads.

## Server acceptance requirements (v2 signature-domain hole, v3 fix)

Legacy signature versions (`v1` / `v2` / `v2a` / `v2d` / `v2h`) do NOT cover
`trust_level`, `attestation_assertion` or `re_attestation_assertion` in the MAC
input domain: an attacker holding the signing key could tamper with those
client-reported fields after signing while the MAC still verified (the
SHA-256("")-class hole). `v3` closes the domain by adding `trustLevel`,
`sha256(attestationAssertion)` and `sha256(reAttestationAssertion)` to the
signed input. Therefore:

- The server MUST reject legacy signature versions for new uploads. Any
  migration window that still accepts legacy versions must be time-boxed, and
  legacy uploads must be treated as untrusted (never as hardware-backed).
- Even for `v3`, the server MUST independently verify each assertion through
  the Apple App Attest validation flow (certificate chain, nonce extension,
  App ID, counter/replay, challenge binding). A v3 MAC only proves the
  assertion bytes were not altered after signing; it does not prove Apple
  issued them.
- A server that only checks the envelope MAC without independently verifying
  the assertion is still exploitable: it has zero hardware trust root, and a
  signing-key holder can forge arbitrary `trust_level` / assertion claims.
The reference validates transport digest/signature only. Session auth, freshness,
atomic replay consumption, field-mapping registry, app/device/scene checks and
Apple assertion verification remain collector responsibilities. A valid signature
never proves a genuine human, and a client trust-level string never grants trust.

`requireHardwareAttestation` is preserved through create, copies and Codable, and
checked by all validated byte/JSON transports. It is local policy, not a trusted
client policy assertion; collector enforcement must be independent. Direct use of
the low-level unvalidated dictionary remains available for compatibility.

## Identity and feature provenance

The SDK omits raw SHA256 IP/ASN/account identity hints. Resolve authenticated account
and server-observed IP inside the collector, using `pseudonymize()` with a server
secret and explicit tenant/app/domain/key-version namespace. No secret belongs in
SDK or Agent. This server reference helper is not yet wired into a collector.
Installation hint and non-unique hardware attribute vector are separate. Old `hp`
is retained as a compatibility exact-match/churn hint; no hash-distance similarity.
All SDK attributes are client claims, including inner `server`/`sr` objects. They
must never populate trusted server aggregation. Top-level server aggregates are
rejected by the reference boundary.

The compatibility type `LocalDeviceClusterDetector` now emits
`local_identity_churn`, local-installation scope, and distinct local fingerprints.
It emits no IP/account key or distinct-device count. Its score and threshold are
unchanged. Historical cluster signal remains understood; local churn does not set
the compressed graph-cluster bit. Historical regression assertions covered this semantic correction; the test
files have since been removed at the maintainer's request.

## Generated active transport

`report-upload.schema.json` is the source for Python structural validation and
Swift `GeneratedReportWire.swift`, called by the actual GrpcReportPayload transport.
Run `python contracts/generate.py --check` to reject stale generated boundaries.
The historical protobuf documentation is not a second active transport.
`verify_upload_with_base_key` derives v2h keys with RFC 5869, including the SDK's
BE32 emulator flags (server requires zero). Armor mode must supply an authorized
runtime-derived key through `verify_upload`, never a static-key fallback.

## Remaining external gates

`.github/workflows/fusion-contract.yml` checks generated contracts, compiles the
SDK and armor tools, builds the Xcode app for iOS Simulator, and runs the storage,
scoring and envelope-signing tests.
Real-device App Attest/armor checks still require
physical Apple hardware and an authorized application environment. No Detector or
threshold changes are included. Collector integration is implemented in the paired
Agent PR rather than exposing its credentials to the SDK or Agent tools.

## Collector App Attest enrollment and fresh assertion path

Use `CPRiskKit.shared.submitToCollector` for server verification. AppCore delegates
to the same method. The client completes enrollment before requesting the report
challenge, signs the mapped payload and fresh challenge using the same key, and
requires a receipt for the submitted report ID. An unavailable App Attest service
or a failed proof aborts submission.

For a custom transport, configure `AppAttestSigner.configureEnrollment(challenge:submit:)` with authenticated
Collector callbacks. The challenge callback obtains an enrollment challenge and
returns its ID plus decoded base64 bytes. The submit callback sends the exact
`attestKey` object, key ID and challenge ID, and throws unless the Collector accepts
it. Only then does SDK persist the new `server_enrolled.v2` Keychain entry. Old
locally-attested-only keys cannot silently skip server enrollment.

For a report, call
`AppAttestSigner.submitCollectorReport(payloadData:reportId:sessionToken:signingKey:keyId:challenge:submit:)`.
Its challenge callback obtains the assertion challenge; its submit callback sends
the envelope and waits for the Collector acknowledgement. Calls are serialized
through that acknowledgement. The old envelope-only API is deprecated: callers
using it must serialize the entire transaction themselves. The Collector rejects
a second live challenge instead of invalidating the first. On ambiguous network
failure, retry the identical serialized upload, never create a replacement proof.
The SDK retries a timed-out or disconnected report POST once with the same body
before releasing the submission gate. Challenge and enrollment requests are sent
once. A Collector base URL may include a path prefix such as `/risk/v1/`.
After an abandoned transaction, wait for challenge expiry before starting again.
This explicit v3 path generates both App Attest assertions before the envelope MAC:
primary proof signs SHA256(canonical report bytes), second proof signs SHA256(server
challenge bytes). Send via the normal `toGrpcRequestBytes(context:)` transport.
The Collector consumes challenge, increasing counter and evidence in one transaction.
Do not use the armor-derived v3 path (`armor_request_binding_sha256_v1`) against a static-key Collector acceptance policy;
verify it with the build's runtime material via `verify_upload_with_armor_material`.

The server pins the operator-provided Apple App Attestation Root CA, validates the
certificate chain, nonce extension, App ID, counter=0, key ID, environment and COSE
key. Unhandled authenticator extensions fail closed. Synthetic CA tests prove the
validation code path, not a genuine Apple device; real-device validation is required.


## Field mapping depth

The MAC-covered `field_mapping_version` selects an immutable server-owned inverse
mapping and depth. Configure `field_mapping_scopes[version]` as `all` for SDK `.all`
(including dictionaries inside arrays), or `topLevel` for `.topLevel`. Existing
versions default to `topLevel`; allocate a NEW version when changing depth.
The Collector rejects collisions at every decoded dictionary and enforces depth
16 and payload size 1 MiB. Do not reuse a top-level version for recursive mapping.

Keychain reads/writes fail closed with OSStatus; a report fixes one enrolled key
for both assertions.

`CollectorClient` is now the application transport boundary: it configures authenticated
App Attest enrollment, requests assertion challenges, sends the exact v3 HTTP contract
bytes to `/reports`, and waits for a Collector receipt before the serialized transaction
is released. `contracts/architecture_invariants.py` is a permanent minimum CI gate even
when larger native test suites are maintained separately.

`RiskSignalVocabulary.swift` owns `SignalID`, `SignalCategory`, `RiskSignalState`,
and `RiskSignal` inside the existing `CloudPhoneRiskKit` module. The extraction
preserves their declarations, access levels, Codable keys, and state handling;
`RiskReport.swift` retains report construction and Objective-C wrappers.
The architecture gate rejects duplicate definitions and verifies the vocabulary
file's Xcode file reference, Risk group membership, and SDK compile-source entry.
SwiftPM discovers this source through the existing SDK target directory.

### SDK local assessment boundary

`CloudPhoneRiskKit/LocalAssessment/` contains the on-device evaluation engine and
policies. `LocalAssessment` is its result type; `LocalAssessmentEngine.assess`
and `LocalAssessmentAdapter` are the preferred protocol and adapter. Actions are
local recommendations, not server authorization. Existing local enforcement is
unchanged; the server Decision Service remains responsible for business decisions.

`RiskVerdict` and `DecisionEngineAdapter` remain source-compatible aliases.
Existing `DecisionEngine` conformers implementing `decide` gain `assess` through
a default bridge. `LocalAssessmentConfig` preserves the existing `DecisionConfig`
representation. This is source compatibility for rebuilt clients, not a promise
of binary ABI compatibility with precompiled Swift clients after nominal type renames.

> ⚠️ `contracts/check_local_assessment.py`（以及它执行的
> `local_assessment_adapter_regression.swift`）已随 2026-10-04 测试移除而删除，
> 不可复现；下文对该脚本的描述为历史记录。现存可运行的对等检查是
> `python3 contracts/check_adapter_configuration_source.py`（源码级接线与
> 不可变策略拷贝检查，不编译 Swift、不替代原生行为/兼容性可执行文件）。

`python3 contracts/check_local_assessment.py`（历史记录，已删除）曾在 macOS 上构建一个独立的 SwiftPM
consumer，检查旧/新协议一致性与适配器别名（编译期），并对五种信号状态做冻结 legacy JSON
往返。它验证紧凑键、状态标签、动作映射、时间戳、请求 ID 与元数据；不运行设备探针，也不声称
真实设备或服务端授权验证。

The same runner also executed `local_assessment_adapter_regression.swift` (historical, deleted) with
synthetic device/network/behavior inputs. It verified that registered custom
provider signals survive synchronous assessment and every async configuration
path: remote disabled, manager absent, remote failure, remote success, and the
legacy `decide` bridge. A policy refresh preserves the engine's providers and
logging flag; the original engine remains unchanged. This regression uses the
macOS host evaluation path and is not iOS hardware validation. It also checks the adapter configuration contract below, including sync/async parity,
remote/fallback paths, threshold validation, policy preservation, category filtering
before combo/compressed rules, default-provider compatibility, and local-only metadata.

### Adapter configuration contract

All adapter entry points apply local configuration through one path. Async `assess`
and legacy `decide` resolve remote policy first (or use the original policy when
remote configuration is disabled, absent, or fails), then apply local overrides.
`decideSync` never fetches remote configuration and uses the original engine policy.
The caller's engine, custom providers and logging setting are preserved.

- `customThreshold` replaces only the selected scenario's `highThreshold`. It must
  be finite and strictly between that policy's medium and critical thresholds;
  otherwise the complete policy is retained. Other scenarios, medium/critical
  thresholds, action mappings, weights, force/combo/compressed rules, kill switch,
  mutation strategy and all other engine policy fields remain unchanged. Existing
  mutation jitter can still adjust the threshold during evaluation. This is the
  scenario high-risk level/score-floor threshold, not a universal action cutoff;
  existing decision-tree conditions and stronger integrity actions still apply.
- `enabledDetectors` selects exact, case-sensitive built-in signal categories:
  `jailbreak`, `anti_tamper`, `behavior`, `network`, `device`, `environment`.
  Empty sets use all six defaults, whether initialized, mutated, or decoded.
  Categories absent from a nonempty selection are excluded before scoring, combos
  and compression. Jailbreak/network tree conditions and context-derived jailbreak
  forces/family/confidence contributions obey selection too. This config selects
  evidence for assessment; it does not stop already-completed snapshot collection
  or invocation of custom providers. Provider registration names are not categories.
  Unknown categories and caller-owned providers remain supported; unrecognized
  names do not enable a built-in category. Existing built-in network/behavior
  policy switches keep their previous meaning, without newly filtering providers
  or activating previously unused policy flags. `environment`/`anti_tamper`
  select supplied category evidence, not new collectors. Mandatory call-stack
  checks, engine fail-closed paths and explicit `.tampered` evidence cannot be
  disabled by this selection.
- `extras` is caller metadata only. The result's `extras` view exposes it under
  `config.<key>`; generated `requestId`, `timestamp`, and `dm.*` engine metadata
  cannot be overwritten. Attaching extras preserves result identity, timestamp,
  score, action, signals and digest. Caller extras are deliberately absent from
  result Codable and `decisionMetadata`, so they are not automatically forwarded
  through report transport and are not restored after result serialization.
  `DecisionConfig` itself retains its existing Codable representation, including
  `ex`; serializing that configuration explicitly is separate from result transport.

The portable command `python3 contracts/check_adapter_configuration_source.py`
checks wiring and complete immutable policy-copy fields. `--ref <commit>` checks
an older source version with the same assertions. It does not compile Swift or
replace the native behavior/compatibility executables. The deleted
`python3 contracts/check_local_assessment.py` (see above) is not available.
