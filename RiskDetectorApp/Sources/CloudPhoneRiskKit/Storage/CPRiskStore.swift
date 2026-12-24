import Foundation

/// Shared by the SDK writer, retention policy and app history.
public enum CPRiskReportFile {
    public static func filename(encrypted: Bool) -> String {
        let suffix = encrypted ? "bin" : "json"
        return "risk-\(ISO8601.nowString())-\(UUID().uuidString).\(suffix)"
    }

    public static func isReport(_ name: String) -> Bool {
        // Accept previous timestamp-only names as well as the new UUID suffix.
        let timestamp = #"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z"#
        let uuid = #"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"#
        let pattern = #"^risk-(?:[0-9]+|\#(timestamp))(?:-\#(uuid))?\.(?:bin|json)\z"#
        return name.range(of: pattern, options: .regularExpression) != nil
    }
}

#if os(iOS)
@objc(CPR_RiskStore)
public final class CPRiskStore: NSObject {
    @objc public static let shared = CPRiskStore()

    /// 是否启用本地加密存储（AES-GCM + Keychain key）。
    /// Release 构建下不允许关闭加密：setter 赋值 false 会被自动回退为 true。
    @objc public var encryptionEnabled: Bool = true {
        didSet {
            #if !DEBUG
            if !encryptionEnabled {
                Logger.log("CPRiskStore: encryptionEnabled=false rejected in release build")
                encryptionEnabled = true
            }
            #endif
        }
    }

    /// 最多保留多少份报告（超过会删除最旧的）。
    @objc public var maxFiles: Int = 50

    private override init() {}

    /// 保存报告到本地（Application Support）。
    /// - Returns: 保存后的绝对路径（失败返回 nil）
    @objc(saveReport:error:)
    public func save(_ report: CPRiskReport, error: NSErrorPointer) -> String? {
        do {
            let base = try directoryURL()
            try FileManager.default.createDirectory(at: base, withIntermediateDirectories: true)

            let encrypted = encryptionEnabled
            let filename = CPRiskReportFile.filename(encrypted: encrypted)
            let url = base.appendingPathComponent(filename)

            let data: Data
            if encrypted {
                data = try report.encryptedData()
            } else {
                data = report.unencryptedPayloadData(prettyPrinted: true)
            }

            try data.write(to: url, options: [.atomic])
            try applyFileProtection(url: url)
            try enforceRetention(in: base, maxFiles: maxFiles)

            #if DEBUG
            Logger.log("store.save: path=\(url.path) bytes=\(data.count) encrypted=\(encrypted)")
            #endif
            return url.path
        } catch let e as NSError {
            Logger.log("store.save: failed error=\(e)")
            error?.pointee = e
            return nil
        }
    }

    /// 读取并解密（或直接读取明文）一份本地报告文件。
    /// - Returns: 解密后的 JSON 字符串（失败返回 nil）
    @objc(decryptReportAtPath:error:)
    public func decryptReport(atPath path: String, error: NSErrorPointer) -> String? {
        do {
            let url = URL(fileURLWithPath: path)
            let data = try Data(contentsOf: url)
            let plaintext: Data
            if path.hasSuffix(".json") {
                #if DEBUG
                plaintext = data
                #else
                // Release 下不允许直接读取明文报告，防止攻击者通过公开 API 获取敏感数据
                Logger.log("store.decrypt: plaintext report access rejected in release build path=\(path)")
                let e = NSError(
                    domain: "CloudPhoneRiskKit",
                    code: 403,
                    userInfo: [NSLocalizedDescriptionKey: "Plaintext report access not allowed in release build"]
                )
                error?.pointee = e
                return nil
                #endif
            } else {
                plaintext = try PayloadCrypto.decrypt(data)
            }
            return String(data: plaintext, encoding: .utf8) ?? "{}"
        } catch let e as NSError {
            Logger.log("store.decrypt: failed path=\(path) error=\(e)")
            error?.pointee = e
            return nil
        }
    }

    public func directoryURL() throws -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        guard let base else {
            throw NSError(domain: "CloudPhoneRiskKit", code: 1, userInfo: [NSLocalizedDescriptionKey: "applicationSupportDirectory unavailable"])
        }
        return base.appendingPathComponent("CloudPhoneRiskKit/reports", isDirectory: true)
    }

    private func applyFileProtection(url: URL) throws {
        try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
    }

    private func enforceRetention(in dir: URL, maxFiles: Int) throws {
        guard maxFiles > 0 else { return }
        let fm = FileManager.default
        let items = try fm.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: [.contentModificationDateKey, .isRegularFileKey],
            options: [.skipsHiddenFiles]
        ).filter { url in
            guard CPRiskReportFile.isReport(url.lastPathComponent) else { return false }
            return try url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile == true
        }
        let sorted = try items.sorted { a, b in
            let ad = (try a.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            let bd = (try b.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            return ad < bd
        }
        if sorted.count <= maxFiles { return }
        for url in sorted.prefix(sorted.count - maxFiles) {
            do {
                try fm.removeItem(at: url)
                let summary = url.appendingPathExtension("meta.json")
                if (try? summary.resourceValues(forKeys: [.isRegularFileKey]))?.isRegularFile == true {
                    try fm.removeItem(at: summary)
                }
            } catch {
                Logger.log("store.retention: failed to remove \(url.lastPathComponent) error=\(error.localizedDescription)")
            }
        }
    }
}
#endif
