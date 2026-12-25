# 服务端 v3 验签说明

适用于 `/reports` 的 HTTP JSON 上报。参考实现见 `contracts/report_contract.py`，测试向量见 `contracts/fixtures/wire_vectors.json`（名称以 `v3-` 开头）。

## 上线顺序

1. 服务端同时接受 v3 和旧签名，旧签名一律按不可信处理，并设定截止时间。
2. 发布签发 v3 的 SDK。
3. 旧版 App 流量降到可接受范围后，服务端拒绝 `v1` / `v2` / `v2a` / `v2d` / `v2h`。

## 签名输入

按顺序用 `|` 连接，缺失字段用空字符串，UTF-8 编码：

```text
sig_ver|nonce|ts|session_token|report_id|key_id|field_mapping_version|attestation_key_id|trust_level|sha256hex(attestation_assertion)|sha256hex(re_attestation_assertion)|payload
```

- 断言先做 Base64 解码再计算 SHA-256，输出小写 hex；断言缺失时该位置为空，不是空数据的哈希。
- `payload` 是 `payload_json` Base64 解码后的原始字节，不要重新序列化。

## 验签

签名算法是 CPRisk-MAC，填充常量为 `0x6D` / `0xA3`，**不能用标准 HMAC-SHA256 验签**。

| `binding_mode` | 验签密钥 |
|---|---|
| `self_reported_fields_bound_v3` | `key_id` 对应的基础密钥 |
| `plain_hmac_fallback_v1` | 基础密钥；表示加固运行时不可用，应按较低信任处理 |
| `armor_request_binding_sha256_v1` | 加固运行时派生密钥，见下文；不能退回基础密钥 |

`binding_mode` 不在签名域内，只用于选择密钥，不能作为信任依据。

## 加固模式的限制

派生过程为（`MAC(key, message)` 即 CPRisk-MAC）：

```text
k1  = MAC(runtime_material, base_key)
key = MAC(k1, sha256(signature_input))
```

Release 真机构建固定把进程的 ASLR 偏移混入 `runtime_material`（`cprisk_derive_effective_signing_key_core_i`），使离线伪造还需要知道当次进程的内存布局。**这是必需的保护，不会移除。**

上报中不含该偏移，服务端因此无法重算密钥，旧的 v2a 签名也是如此。服务端收到 `armor_request_binding_sha256_v1` 上报时：

- 将签名记为“未验证”，既不当作验签通过，也不当作篡改证据。
- 不要改用基础密钥重试，结果必然不匹配。
- 不要仅凭这类上报放行敏感操作。需要服务端验签的上报请使用 `CollectorClient`。

## 验签之后

验签通过只说明字段未被改动。服务端仍须独立完成：

- 认证 `session_token`，检查 `ts` 时效，并原子消费 `nonce`。
- 按 Apple App Attest 流程验证断言，`clientDataHash = sha256(payload)`，并检查 counter。
- 验证 re-attestation 断言时，`clientDataHash = sha256(challenge)`，challenge 须由服务端下发且仅用一次。
- 自行计算信任等级，不能直接采信 `trust_level`。
