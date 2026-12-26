# 服务端 v3 验签说明

适用于 `/reports` 的 HTTP JSON 上报。参考实现见 `contracts/report_contract.py`，测试向量见 `contracts/fixtures/wire_vectors.json`（名称以 `v3-` 开头）。

## Collector 验真入口

业务 App 调用 `CPRiskKit.shared.submitToCollector` 或 AppCore 的同名接口。使用 HTTPS、证书公钥固定和 Bearer 认证。服务端将凭据与租户、应用、设备和会话绑定，并核对上报场景。

1. 首次注册时，客户端向 `POST /attestation/challenge` 申请 `enrollment` 挑战，再向 `POST /attestation/enroll` 提交密钥 ID、Apple 证明和挑战 ID。服务端验证 Apple 证书链、应用标识、环境、挑战和密钥后保存公钥，客户端收到成功响应后才缓存密钥 ID。
2. 每份报告向 `POST /attestation/challenge` 申请 `assertion` 挑战，服务端返回非空 `challenge_id` 和 Base64 编码的 `challenge`（解码后至少 32 字节）。
3. `POST /reports` 必须校验 v3 基础密钥 MAC、已注册密钥的两份断言及递增计数器。拒绝缺失证明和降级信封。原子消费挑战、更新计数器并记录报告。成功响应须包含非空 `evidence_id` 和对应的 `report_id`，可附带 `idempotent_replay`。
4. 回执确认接收，业务处置由服务端决定。Python 参考验签函数仅检查协议和 MAC，Apple 证明验证由配对 Collector 完成。

## 上线顺序

1. 先部署要求 v3 和两份断言的 Collector。旧客户端如需过渡，在原接口限时接收旧签名，按不可信处理。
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

## 加固模式验签

派生过程为（`MAC(key, message)` 即 CPRisk-MAC）：

```text
k1  = MAC(runtime_material, base_key)
key = MAC(k1, sha256(signature_input))
```

签名密钥不含进程内存偏移。构建工具按启动时两次读取最终代码段、一次读取 Pass 4 锚点的顺序计算预期材料。发版前须用对应构建在正常真机上对照验签。

1. 发版流水线使用加固时的根密钥和同一构建种子（`CPRISK_ARMOR_BUILD_SEED`），对最终加固产物调用 `ArmorRuntimeMaterialDeriver.derive(from:rootKey:)`（`cprisk-armor/Sources/MachOKit`），得到 32 字节材料。
2. 材料按 App 版本和构建号存入服务端密钥管理，按 Team ID 隔离，权限与基础密钥相同。
3. 收到 `armor_request_binding_sha256_v1` 上报时，用对应构建的材料和 `key_id` 对应的基础密钥派生 `key` 后验签。参考实现：`contracts/report_contract.py` 的 `verify_upload_with_armor_material`。
4. 不要改用基础密钥重试。

Pass 12 当前最多支持 64 个待加密页面。超出上限时加固工具会报错。对已加密的构建，还需要验证真机能完成加载、初始化和上报。未通过构建对照测试时，服务端应将这类报告标为未验证，硬件验真走 `submitToCollector`。

验签失败时先检查产物、构建种子和密钥版本是否匹配。客户端检测到调试器、Hook 等异常时也会扰动派生密钥，不能单凭失败认定恶意。

材料随二进制分发，逆向者可能提取，加固 MAC 只提高伪造成本。需要硬件级验真的上报请使用 `submitToCollector`。

## 验签之后

验签通过只说明字段未被改动。服务端仍须独立完成：

- 认证 `session_token`，检查 `ts` 时效，并原子消费 `nonce`。
- 按 Apple App Attest 流程验证断言，`clientDataHash = sha256(payload)`，并检查 counter。
- 验证 re-attestation 断言时，`clientDataHash = sha256(challenge)`，challenge 须由服务端下发且仅用一次。
- 自行计算信任等级，不能直接采信 `trust_level`。
