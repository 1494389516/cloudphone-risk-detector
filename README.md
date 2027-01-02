<p align="center">
  <img src="https://img.shields.io/badge/Platform-iOS%2014%2B-0A84FF?style=for-the-badge&logo=apple&logoColor=white" alt="Platform">
  <img src="https://img.shields.io/badge/Swift-5.9-F05138?style=for-the-badge&logo=swift&logoColor=white" alt="Swift">
  <img src="https://img.shields.io/badge/SDK-9.5-FF3B30?style=for-the-badge" alt="SDK">
  <img src="https://img.shields.io/badge/SPM-Compatible-34C759?style=for-the-badge&logo=swift&logoColor=white" alt="SPM">
  <img src="https://img.shields.io/badge/License-MIT-34C759?style=for-the-badge" alt="License">
</p>

<h1 align="center">CloudPhoneRiskKit</h1>

<p align="center">
  <strong>iOS 端环境风险检测 SDK — 识别越狱、云手机、Hook 注入与机房设备</strong>
</p>

<p align="center">
  在端侧采集设备、运行时和行为信号，按业务场景给出风险分，并把签名报告提交到服务端。
</p>

---

## 目录

- [项目速览](#项目速览)
- [行为仿真 v5：跨设备误报率与三态覆盖率（报告与复算脚本）](experiments/behavior_sim_v5/README.md)
- [9.5 更新](#95-更新)
- [集成方式](#集成方式)
- [架构总览](#架构总览)
- [检测能力矩阵](#检测能力矩阵)
- [壳保护工作流](#壳保护工作流)
- [SDK 工程架构](#sdk-工程架构)
- [灰度与降级机制](#灰度与降级机制)
- [服务端协议](#服务端协议)
- [性能与精度目标](#性能与精度目标)
- [项目结构](#项目结构)
- [构建与测试](#构建与测试)
- [版本演进](#版本演进)
- [文档索引](#文档索引)
- [许可证](#许可证)

---

## 项目速览

| 组件 | 路径 | 作用 |
|------|------|------|
| `CloudPhoneRiskKit` | `RiskDetectorApp/Sources/CloudPhoneRiskKit/` | SDK 主体：检测、评分、加密存储、签名上报 |
| `CloudPhoneRiskAppCore` | `RiskDetectorApp/Sources/CloudPhoneRiskAppCore/` | 应用层：配置加载、检测流程、历史报告 |
| `CRiskCore` | `RiskDetectorApp/Sources/CRiskCore/` | C 运行时：完整性校验、反调试、解密 |
| `RiskDetectorApp` | `RiskDetectorApp/App/` | SwiftUI 示例 App |
| `cprisk-armor` | `cprisk-armor/` | 编译后二进制加固 CLI |

### 运行模式

| 模式 | 适用场景 | 内容 |
|------|----------|------|
| `App Store Safe` | App Store 分发 | 本地风险信号，低侵入检测 |
| `Enhanced` | 支付、提现等高风险业务 | 增加反篡改、环境一致性和服务端信号融合 |
| `Research / Enterprise` | 企业包、安全研究、内部灰度 | 增加反调试、动态插桩和运行时完整性探针 |
| `Armored Release` | 加固发布产物 | 配合 `cprisk-armor` 使用 |

## 9.5 更新

- **统一 v3 签名**：`buildSecureReportEnvelope` 系列接口全部签发 v3，App Attest 断言和信任等级都在签名范围内。
- **Collector 上报**：新增 `submitToCollector`，一次调用完成 App Attest 注册、挑战、双断言、提交和回执校验。
- **服务端可验加固签名**：加固签名密钥不再混入内存偏移，服务端可用对应构建的加固材料验签。
- **历史报告**：修复报告丢失、误删和保留上限失效，读取失败时会提示用户。

**升级要求**：服务端先支持 v3 验签，再发布集成 9.5 的 App。对接步骤见[服务端 v3 验签说明](CloudPhoneRiskKit_文档/SERVER_V3_VERIFICATION.md)，完整变更见 [CHANGELOG](CloudPhoneRiskKit_文档/CHANGELOG.md)。

---

## 集成方式

| 方式 | 适用场景 | 预估工时 |
|------|---------|---------|
| **Swift Package Manager** | 最推荐，Git URL 或本地路径 | < 30 min |
| **CocoaPods** | 按 `INTEGRATION_GUIDE.md` 自建 podspec 或 `:path` 引用（仓库内不提供 podspec） | < 1 h |
| **XCFramework** | 预编译二进制分发，无需暴露源码 | < 1 h |
| **手动集成** | 直接拖入源码 + CRiskCore | < 2 h |

详见[集成指南](CloudPhoneRiskKit_文档/INTEGRATION_GUIDE.md)。

### 快速开始

只做本地检测时，调用 `evaluateAsync` 即可。需要上报时，在 Xcode 开启 App Attest 能力，配置 Collector 的 HTTPS 地址和证书公钥摘要，并由业务侧提供会话凭据与签名密钥。

```swift
import Foundation
import CloudPhoneRiskKit

// App 启动时调用一次，pins 由宿主配置，格式为 sha256/<Base64 编码的 SPKI 摘要>。
func startRiskKit(pins: [String]) {
    CPRiskKit.configurePinnedCertificateHashes(pins)
    CPRiskKit.shared.start()
}

func submitPaymentReport(
    collectorURL: URL, bearerToken: String, appId: String,
    sessionToken: String, signingKey: String, keyId: String
) async throws -> CollectorClient.Receipt {
    let report = await CPRiskKit.shared.evaluateAsync(scenario: .payment)
    return try await CPRiskKit.shared.submitToCollector(
        report: report, collectorURL: collectorURL, bearerToken: bearerToken,
        appId: appId, sessionToken: sessionToken, signingKey: signingKey,
        keyId: keyId, scene: "payment"
    )
}
```

首次上报会先注册 App Attest 密钥，再获取一次性挑战。SDK 收到与报告 ID 匹配的回执后返回；设备不支持 App Attest、注册或断言失败时抛错。回执表示 Collector 已接收报告，是否放行由服务端决定。

### Objective-C 接入

```objc
#import <CloudPhoneRiskKit/CloudPhoneRiskKit-Swift.h>

CPRiskKitObjCBridge *bridge = [[CPRiskKitObjCBridge alloc] init];
[bridge startWithConfig:nil];
[bridge evaluateAsyncWithScenario:CPRiskScenarioObjCPayment
                       completion:^(CPEvaluationResult *result) {
    NSLog(@"score=%ld level=%@", (long)result.score, result.levelName);
}];
```

---

## 架构总览

```mermaid
flowchart TB
    App["业务 App / 示例 App"] --> Kit
    subgraph SDK["CloudPhoneRiskKit（Swift SDK）"]
        Kit["CPRiskKit 主入口<br/>生命周期 · 评估 · 上报"]
        JB["越狱检测<br/>11 个 Detector"]
        AT["反篡改与抗绕过<br/>Hook · 注入 · 完整性"]
        PV["环境与硬件<br/>GPU · DRM · 电池"]
        BH["行为与网络<br/>触摸 · 运动 · VPN"]
        SV["服务端聚合信号<br/>IP · 机房 · 风险标签"]
        Engine["RiskDetectionEngine<br/>场景策略 · 组合规则 · 决策树"]
        Report["CPRiskReport<br/>分数 · 等级 · 信号"]
        Store["本地加密存储<br/>历史报告"]
        Envelope["本地信封<br/>加固派生密钥"]
        Client["CollectorClient<br/>App Attest 双断言 · v3"]
        Kit --> JB & AT & PV & BH & SV
        JB & AT & PV & BH & SV --> Engine
        Engine --> Report
        Report --> Store
        Report --> Envelope & Client
    end
    Armor["cprisk-armor<br/>编译后加固 CLI"] -. "加固二进制" .-> Core["CRiskCore（C 运行时）<br/>完整性校验 · 反调试"]
    Core -. "签名材料" .-> Envelope
    Client --> Server["Collector 服务端<br/>验签 · 校验断言 · 返回回执"]
```

服务端验真使用 `submitToCollector`。本地加固信封由服务端用对应构建的加固材料验签，见[服务端 v3 验签说明](CloudPhoneRiskKit_文档/SERVER_V3_VERIFICATION.md)。

### 信号分类与权重

| 类型 | 判定逻辑 | 典型信号 | 权重范围 |
|------|----------|----------|----------|
| **硬信号** | 本地独立判定，单点即可触发 | 越狱文件、DRM 降级、ChargeCounter 异常、PLT 篡改、ObjC Swizzle、异常端口劫持、SDK 二进制替换、DYLD Interpose、代码签名链断裂 | 80 – 100 |
| **软信号** | 需结合场景综合评分 | VPN、行为异常、电压方差低、挂载点异常、时序侧信道、线程枚举异常、指纹突变、行为数据不足、传感器回放 | 30 – 75 |
| **服务端信号** | 依赖外部聚合接口 | 机房 IP、ASN 黑名单、IP 设备聚合度、图社区风险、硬件画像聚集 | 55 – 100 |

---

## 检测能力矩阵

| 检测域 | 规模 | 关键技术 |
|--------|------|----------|
| 越狱检测 | 11 Detectors | 路径/符号/挂载点/沙盒/环境变量/dylib/链接器/URL Scheme/fork/写入测试/指针验证 |
| 反篡改 & 抗绕过 | 42 个文件 | Frida 检测（线程/堆/模块/Socket/时序/运行时共识）、PLT/GOT、RWX、ObjC Swizzle/Inline Hook、DYLD Interpose、异常端口、SDK 二进制校验、代码段哈希、DualPathValidator 三路校验、SVC 直调、匿名内存隐写、fsid 隔离、指令计数器双路、AppSigningIdentity 反重打包、LLDB JIT、TaskPort Audit |
| 反绕过增强 | 11 个文件 | LibcPrologueGuard、MultiPathConsistency、RuntimeIntegrityValidator、SDKBinaryIntegrity、TextSegmentIntegrity、FingerprintDeobfuscation、IntegrityBaselineEnvCheck、RandomizedDetection、MultiPathFileDetector |
| 硬件信任根 | 2 | App Attest（TOCTOU 安全 + requireAttestation 强制）、Secure Enclave 硬件绑定签名 |
| 执行流 & 内存 | 3 | CallStack ROP/JOP 链检测、Syscall Canary 探针致盲、HoneypotMemory 三页 + SIGBUS |
| 内核 Hook 侧信道 | 4 策略 | 时序分布 / inode 一致性 / 时钟交叉 / 返回值熵 |
| 物理环境探测 | 19 Providers | GPU 渲染指纹、DRM、电池熵、Board ID、IMU 噪声谱、传感器回放、显示 Mux、生物特征、音频路由、Baseband 隔离、网络接口、时间模式、设备年龄、硬件能力、环境一致性、分层一致性、VPhone 硬件 |
| 行为信号 | 4 | 触摸捕获、运动采样、行为耦合、行为信号聚合 |
| 服务端聚合 | 4 维 | 公网 IP/ASN、机房属性、IP 设备聚合度、图特征反哺 |

`DetectorRegistry.DetectorType` 注册类型为 17 种。

---

## 壳保护工作流

```mermaid
flowchart TB
    Src["源码"] -->|swift build| Lib["SDK 静态库"] -->|Link| Bin["App 二进制"] --> CLI
    subgraph CLI["cprisk-armor（ABI v3，按执行顺序）"]
        direction TB
        A["代码与元数据<br/>1 字符串加密 → 2 元数据抹除 → 8 指令替换<br/>→ 7 反调试注入 → 9 控制流编排 → 10 导入表加密"]
        B["完整性与数据<br/>4 完整性锚点 → 3 数据段加密 → 5 结构混淆"]
        C["收尾<br/>12 代码段页级加密 → 6 符号混淆 → 11 Header 加密"]
        V["13 VMProtector<br/>已禁用，CLI 拒绝执行"]
        A --> B --> C
        A -.- V
    end
    CLI --> Out["加固后的二进制"] --> RT["CRiskCore 运行时<br/>验证 · 解密 · 完整性校验 · Anti-Dump"]
    RT --> Mat["派生 armor 签名材料"]
    classDef off fill:#eee,stroke:#999,color:#666,stroke-dasharray:5 5
    class V off
```

使用时显式选择 Pass 1–12。`--all` 包含已禁用的 Pass 13，CLI 会报错退出。Pass 12 最多加密 64 个代码页，超出时构建失败，大型 App 需关闭 Pass 12。

### 静默毒化

检测到篡改时，SDK 不崩溃也不返回错误码，而是让后续密钥派生出错：

1. **KDF 链路**：完整性锚点哈希参与密钥派生，代码被改后字符串和数据解密出错误明文。
2. **签名链路**：加固运行时材料参与 HMAC 密钥派生，篡改后服务端验签失败。
3. **独立通道**：watchdog、代码签名、异常端口、Anti-Dump、白盒、CFF 等共 15 条通道分别触发。

---

## SDK 工程架构

### 模块拆分

主入口 `CPRiskKit` 按职责拆分为多个 extension：

| 模块 | 职责 |
|------|------|
| `CPRiskKitConfiguration` | 信号 ID、混淆常量、自适应配置、Armor 状态枚举 |
| `CPRiskKitLifecycle` | `start()` / `stop()` / 观察者绑定 / watchdog 心跳 / provider 注册 |
| `CPRiskKitEvaluation` | `evaluate()` 管线 / 信号采集 / 评分 / 自适应节流 |
| `CPRiskKitArmorBridge` | Armor 运行时初始化 / 材料派生 / anti-debug 模式 |
| `CPRiskKitReporting` | 报告构建 / 安全上报 / 信封签名 / 远程配置 |
| `CPRiskKitDiagnostics` | watchdog 快照 / armor 快照 / async-await 诊断 API |
| `IsolationContext` | 多实例进程隔离 / App Group 共享 / Keychain 命名空间 |
| `CPRiskKitObjCBridge` | Objective-C 完整桥接层（`@objc` enum 包装 + completion handler） |

### 多实例隔离

```swift
// 主 App — 默认上下文
let kit = CPRiskKit.shared

// Keyboard Extension — 独立上下文
let kbKit = CPRiskKit.scoped(
    identifier: "com.app.keyboard",
    group: "group.com.company.app"
)
```

每个 `IsolationContext` 拥有独立的 Keychain prefix、存储路径、评估状态缓存和远程配置引用。

### 多租户密钥管理

`TenantKeyManager` 提供 Keychain-backed 的 per-tenant 密钥全生命周期管理：

| 状态 | 含义 |
|------|------|
| `active` | 当前用于签名/加密的密钥 |
| `pending` | 轮换目标 — grace period 后升格为 active |
| `retired` | 前一版 active，grace period 内仍可用于验证 |
| `revoked` | 紧急撤销 — 永不用于任何操作 |

### C/Swift ABI 契约

`cprisk_armor_abi.h` 声明语义化版本（`CPRISK_ABI_VERSION_MAJOR.MINOR.PATCH`），运行时可通过 `cprisk_abi_version()` 查询。完整兼容性矩阵见 `CloudPhoneRiskKit_文档/ABI_CONTRACT.md`。

---

## 灰度与降级机制

### 紧急熔断（Kill Switch）

`RemoteConfig.securityHardening.killSwitchEnabled` 远程下发 → 决策引擎强制 `score=0 / action=allow` → 所有拦截立即失效。`localKillSwitchOverride` 防止远程配置被劫持后一键关闭防护。

### 三态熔断器（Circuit Breaker）

| 状态 | 行为 |
|------|------|
| **closed** | 正常拉取远程配置 |
| **open** | 连续失败 ≥3 次后触发，跳过拉取，返回当前配置 |
| **half-open** | 冷却期（30s→60s→120s→300s 指数递增）后允许一次探测 |

### 配置降级链

1. **内存缓存** → 2. **磁盘已验签缓存** → 3. **本地默认配置** → 4. **安全地板强制**（Release 下关键开关始终开启）

### 签名降级

| `requireArmor` | armor 状态 | 行为 |
|:---:|:---:|------|
| `true`（默认） | 不可用 | 抛出 `armorRuntimeUnavailable` |
| `false` | 不可用 | 仍签发 v3，改用基础密钥，`binding_mode` 标为 `plain_hmac_fallback_v1` |

### 检测器 Fail-Closed

| 场景 | 降级行为 |
|------|----------|
| 检测器超时 / 异常 | 返回 `score=80` |
| PhysicalSensorProbe 冷启 | `pending_prewarm`（score=0，后台预热） |
| Keychain 不可用 | UserDefaults 降级 → `ephemeral:` 前缀 ID |
| App Attest 不可用 | Collector 上报抛错，本地信封可显式允许降级 |

---

## 服务端协议

| 协议格式 | 路径 | 说明 |
|---------|------|------|
| OpenAPI 3.0 | `CloudPhoneRiskKit_文档/api/openapi.yaml` | REST 端点：evaluate / report / config / health |
| Protobuf v3（旧版） | `CloudPhoneRiskKit_文档/api/risk_service.proto` | 旧 gRPC 协议存档，新接入使用 OpenAPI |

协议涵盖 `ReportEnvelope`、`ServerSignals`、`ServerRiskPolicy`、`RemoteConfig` 等交互结构。

---

## 性能与精度目标

以下为设计目标，真机基准待采集。

| 指标 | 目标值 |
|------|--------|
| 真阳性率 (TPR) | ≥ 99.2% |
| 误杀率 (FPR) | ≤ 0.05% |
| `evaluate()` P95 延迟 | < 200 ms |
| 冷启动耗时 | < 500 ms |
| Kill Switch 生效时间 | < 30s（配置拉取间隔内） |

分场景指标与版本支持矩阵见 [SLA](CloudPhoneRiskKit_文档/SLA.md)。

---

## 项目结构

```
.
├── cprisk-armor/                              # 编译后壳工具链 (SPM CLI · 源代码)
│   ├── Sources/
│   │   ├── cprisk-armor/                       # CLI 入口 (Pass 编排，Pass 13 已禁用)
│   │   ├── MachOKit/                           # Mach-O 读写 + ABI + WhiteBox
│   │   ├── StringEncryptor/                    # Pass 1
│   │   ├── MetadataScrubber/                   # Pass 2
│   │   ├── DataSegmentEncryptor/               # Pass 3
│   │   ├── IntegrityAnchor/                    # Pass 4
│   │   ├── StructureObfuscator/                # Pass 5
│   │   ├── SymbolStripper/                     # Pass 6
│   │   ├── AntiDebugInjector/                  # Pass 7
│   │   ├── InstructionSubstitution/            # Pass 8
│   │   ├── ControlFlowOrchestrator/            # Pass 9
│   │   ├── ImportEncryptor/                    # Pass 10
│   │   ├── HeaderEncryptor/                    # Pass 11
│   │   ├── TextSegmentEncryptor/               # Pass 12
│   │   └── VMProtector/                        # Pass 13（已禁用）
│
├── RiskDetectorApp/
│   ├── App/                                    # SwiftUI 示例应用
│   ├── Sources/
│   │   ├── CRiskCore/                          # C 自保护核心 (56 .c · 24 个公开头文件)
│   │   │   ├── cprisk_integrity.c              # 主初始化 + 完整性校验
│   │   │   ├── cprisk_whitebox.c               # 白盒 PRF 引擎
│   │   │   ├── cprisk_vm_interpreter.c         # VM 运行时解释器
│   │   │   ├── cprisk_vm_oph_{basic,lane,branch,bitwise,vreg,nested,table}.c
│   │   │   ├── cprisk_text_encrypt.c           # __TEXT 页级解密
│   │   │   ├── cprisk_memory_guard.c           # Anti-Dump
│   │   │   ├── cprisk_mte_guard.c              # MIE/MTE 姿态
│   │   │   ├── direct_syscall.c                # SVC #0x80 直调
│   │   │   └── include/ (24 headers)
│   │   ├── CloudPhoneRiskAppCore/              # 应用层编排
│   │   └── CloudPhoneRiskKit/                  # SDK 主体 (209 Swift 文件)
│   │       ├── Core/                            # 主入口 extension + IsolationContext
│   │       ├── Config/                          # 远程配置 + TenantKeyManager
│   │       ├── Detection/
│   │       │   ├── AntiTampering/ (42)  # 反篡改检测器
│   │       │   ├── AntiBypass/ (11)   # 抗绕过检测器
│   │       │   └── Adapter/                     # 检测器注册 & 适配
│   │       ├── Jailbreak/Detectors/ (11)        # 越狱检测器
│   │       ├── Providers/ (19)                  # 信号 Provider
│   │       ├── LocalAssessment/                 # 端侧评估 + 场景策略
│   │       ├── Risk/                            # 报告封装 + v3 签名
│   │       ├── Internal/CFF/                    # 源码级控制流平坦化
│   │       ├── ObjCBridge/                      # Objective-C 桥接层
│   │       ├── Storage/                         # AES-GCM 加密存储
│   │       ├── TrustChain/                      # 端侧信任根链
│   │       └── Util/                            # SVC 直调 / 混淆 / 加密
│   └── Tests/                                  # 存储、评分、签名及 Collector 回归测试
│
├── contracts/                                  # 端云协议定义 + 生成与架构检查脚本
├── experiments/                                # VM 运行时代码生成脚本
│
├── CloudPhoneRiskKit_文档/                      # 文档
│   ├── CloudPhoneRiskKit_使用说明.md
│   ├── CloudPhoneRiskKit_SDK_隐私声明.md
│   ├── CloudPhoneRiskKit_AppStore_合规指南.md
│   ├── 架构设计文档.md / 威胁模型文档.md
│   ├── ABI_CONTRACT.md                          # C/Swift ABI 兼容性契约
│   ├── SERVER_V3_VERIFICATION.md               # 服务端 v3 验签说明
│   ├── SLA.md                                   # 服务等级协议
│   ├── CHANGELOG.md                             # 变更日志（3.0→9.5）
│   ├── PERFORMANCE_BENCHMARK.md                 # 性能基准报告
│   ├── INTEGRATION_GUIDE.md                     # 集成指南
│   ├── INTEGRATION_COST.md                      # 接入工时评估
│   ├── XCFRAMEWORK_BUILD.md                     # XCFramework 构建
│   ├── SDK_PORTAL_SPEC.md                       # Portal 控制台设计
│   └── api/ (openapi.yaml + risk_service.proto) # 服务端协议规范
│
└── README.md
```

---

## 构建与测试

```bash
swift build --package-path RiskDetectorApp
swift test --package-path RiskDetectorApp
```

Release（设备 SDK）：

```bash
cd RiskDetectorApp && xcodebuild \
  -scheme CloudPhoneRiskKit \
  -configuration Release \
  -sdk iphoneos build CODE_SIGNING_ALLOWED=NO
```

CI 运行报告存储、风险评分、v3 签名和 Collector 上报测试，编译 SDK、加固工具和示例 App，并检查生成契约与架构约束。加固后的产物和真机检测效果需在发布前用真机验证。

---

## 版本演进

| 版本 | 主要内容 |
|------|----------|
| **9.5** | 统一 v3 签名、Collector 上报、历史报告修复 |
| **9.0** | v3 签名域、白盒密钥链重建、检测链 HMAC 证明、RootHide 检测 |
| **7.x** | Pass 12 代码段加密、MIE/MTE 姿态检测、多实例隔离、Objective-C 桥接、多租户密钥管理 |
| **6.x** | `cprisk-armor` 加固工具链（Pass 1–11）、白盒加密、反重打包、控制流平坦化、反调试 |
| **5.x** | 端侧信任根链、挑战式验证、vPhone 与云手机运维特征检测、SVC 直调 |
| **4.x** | App Attest 与 Secure Enclave、调用栈检测、蜜罐内存、内核 Hook 侧信道 |
| **3.x** | 分层检测架构、场景决策树、Frida 检测、代码段完整性校验 |

逐版本记录见 [CHANGELOG](CloudPhoneRiskKit_文档/CHANGELOG.md)。

---

## 文档索引

| 分类 | 文档 | 路径 |
|------|------|------|
| **使用** | SDK 使用与构建说明 | [CloudPhoneRiskKit_使用说明.md](CloudPhoneRiskKit_文档/CloudPhoneRiskKit_使用说明.md) |
| **使用** | 集成指南 (SPM/CocoaPods/XCFramework) | [INTEGRATION_GUIDE.md](CloudPhoneRiskKit_文档/INTEGRATION_GUIDE.md) |
| **使用** | 接入工时评估 | [INTEGRATION_COST.md](CloudPhoneRiskKit_文档/INTEGRATION_COST.md) |
| **使用** | XCFramework 构建指南 | [XCFRAMEWORK_BUILD.md](CloudPhoneRiskKit_文档/XCFRAMEWORK_BUILD.md) |
| **合规** | SDK 隐私声明 | [CloudPhoneRiskKit_SDK_隐私声明.md](CloudPhoneRiskKit_文档/CloudPhoneRiskKit_SDK_隐私声明.md) |
| **合规** | App Store 合规指南 | [CloudPhoneRiskKit_AppStore_合规指南.md](CloudPhoneRiskKit_文档/CloudPhoneRiskKit_AppStore_合规指南.md) |
| **架构** | 架构设计文档 | [架构设计文档.md](CloudPhoneRiskKit_文档/架构设计文档.md) |
| **架构** | 威胁模型文档 | [威胁模型文档.md](CloudPhoneRiskKit_文档/威胁模型文档.md) |
| **协议** | C/Swift ABI 兼容性契约 | [ABI_CONTRACT.md](CloudPhoneRiskKit_文档/ABI_CONTRACT.md) |
| **协议** | 服务端 v3 验签说明 | [SERVER_V3_VERIFICATION.md](CloudPhoneRiskKit_文档/SERVER_V3_VERIFICATION.md) |
| **协议** | OpenAPI 3.0 服务端规范 | [api/openapi.yaml](CloudPhoneRiskKit_文档/api/openapi.yaml) |
| **协议** | Protobuf v3 消息定义 | [api/risk_service.proto](CloudPhoneRiskKit_文档/api/risk_service.proto) |
| **运营** | 服务等级协议 (SLA) | [SLA.md](CloudPhoneRiskKit_文档/SLA.md) |
| **运营** | 性能基准报告 | [PERFORMANCE_BENCHMARK.md](CloudPhoneRiskKit_文档/PERFORMANCE_BENCHMARK.md) |
| **运营** | 开源发布与可验证性清单 | [OPEN_SOURCE_READINESS.md](CloudPhoneRiskKit_文档/OPEN_SOURCE_READINESS.md) |
| **运营** | 变更日志 (CHANGELOG) | [CHANGELOG.md](CloudPhoneRiskKit_文档/CHANGELOG.md) |
| **运营** | SDK Portal 控制台设计 | [SDK_PORTAL_SPEC.md](CloudPhoneRiskKit_文档/SDK_PORTAL_SPEC.md) |
| **运营** | 加固审计与修复记录 | [Armor-Hardening-Audit.md](CloudPhoneRiskKit_文档/Armor-Hardening-Audit.md) |
| **架构** | rustFrida 威胁分析报告 | [rustFrida_威胁分析报告.md](CloudPhoneRiskKit_文档/rustFrida_威胁分析报告.md) |
| **使用** | 集成指南（中文） | [集成指南.md](CloudPhoneRiskKit_文档/集成指南.md) |
| **使用** | 构建产物与路径配置 | [构建产物与路径配置.md](CloudPhoneRiskKit_文档/构建产物与路径配置.md) |

---

## 许可证

[MIT](LICENSE)
