import CloudPhoneRiskKit
import Foundation

public struct StoredRiskReport: Sendable, Hashable {
  public var path: String
  public var filename: String
  public var modifiedAt: Date?
  public var bytes: Int64
  public var isEncrypted: Bool
}

/// 检测 App 的“报告存储层”：负责列举/读取/清空本地报告文件。
public enum RiskReportStorage {
  #if DEBUG
    private static let testOverrideLock = NSLock()
    private static var _testBaseDirectoryOverride: URL?
    static var testBaseDirectoryOverride: URL? {
      get { testOverrideLock.withLock { _testBaseDirectoryOverride } }
      set { testOverrideLock.withLock { _testBaseDirectoryOverride = newValue } }
    }
  #endif

  static func resolveBaseDirectory(
    applicationSupportDirectories: [URL],
    cachesDirectories: [URL],
    temporaryDirectory: URL
  ) -> URL {
    if let applicationSupportDirectory = applicationSupportDirectories.first {
      return applicationSupportDirectory
    }
    if let cachesDirectory = cachesDirectories.first {
      return cachesDirectory.appendingPathComponent("CloudPhoneRiskKit", isDirectory: true)
    }
    return temporaryDirectory.appendingPathComponent("CloudPhoneRiskKit", isDirectory: true)
  }

  public static func reportsDirectoryURL() throws -> URL {
    #if DEBUG
      if let testBaseDirectoryOverride {
        return testBaseDirectoryOverride.appendingPathComponent("reports", isDirectory: true)
      }
    #endif

    #if os(iOS)
    return try CPRiskStore.shared.directoryURL()
    #else
    let fileManager = FileManager.default
    let base = resolveBaseDirectory(
      applicationSupportDirectories: fileManager.urls(
        for: .applicationSupportDirectory, in: .userDomainMask),
      cachesDirectories: fileManager.urls(for: .cachesDirectory, in: .userDomainMask),
      temporaryDirectory: fileManager.temporaryDirectory
    )
    return base.appendingPathComponent("reports", isDirectory: true)
    #endif
  }

  public static func list() -> [StoredRiskReport] {
    guard let dir = try? reportsDirectoryURL() else { return [] }
    return list(in: dir)
  }

  public static func list(in dir: URL) -> [StoredRiskReport] {
    let fm = FileManager.default
    guard
      let items = try? fm.contentsOfDirectory(
        at: dir,
        includingPropertiesForKeys: [.contentModificationDateKey, .fileSizeKey, .isRegularFileKey],
        options: [.skipsHiddenFiles]
      )
    else { return [] }

    let out: [StoredRiskReport] = items.compactMap { url in
      guard let values = try? url.resourceValues(forKeys: [.contentModificationDateKey, .fileSizeKey, .isRegularFileKey]),
            values.isRegularFile == true else { return nil }
      let bytes = Int64(values.fileSize ?? 0)
      let name = url.lastPathComponent
      if name.hasSuffix(".meta.json") { return nil }
      return StoredRiskReport(
        path: url.path,
        filename: name,
        modifiedAt: values.contentModificationDate,
        bytes: bytes,
        isEncrypted: !name.hasSuffix(".json")
      )
    }

    return out.sorted { (a, b) in
      let ad = a.modifiedAt ?? .distantPast
      let bd = b.modifiedAt ?? .distantPast
      return ad > bd
    }
  }

  public static func loadJSONString(atPath path: String) -> String? {
    #if os(iOS)
      return CPRiskStore.shared.decryptReport(atPath: path, error: nil)
    #else
      // 与 iOS 一致：只接受加密落盘的 `.bin` 文件；解密失败返回 nil。
      // 历史明文 `.json` 文件不再被读取（Release 下明文报告不得解析）。
      guard !path.hasSuffix(".json") else { return nil }
      guard let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
            let plaintext = try? CPRiskReport.decryptStoredData(data) else { return nil }
      return String(data: plaintext, encoding: .utf8)
    #endif
  }

  public static func loadDTO(atPath path: String) -> RiskReportDTO? {
    guard let json = loadJSONString(atPath: path) else { return nil }
    guard let data = json.data(using: .utf8) else { return nil }
    return RiskReportMapper.dto(from: data)
  }

  public static func listSummaries() -> [(report: StoredRiskReport, summary: RiskReportSummary?)] {
    guard let dir = try? reportsDirectoryURL() else { return [] }
    return listSummaries(in: dir)
  }

  public static func listSummaries(in dir: URL) -> [(
    report: StoredRiskReport, summary: RiskReportSummary?
  )] {
    let reports = list(in: dir)
    return reports.map { r in
      if let meta = RiskReportSummaryIO.readMeta(reportPath: r.path) {
        return (r, meta)
      }
      guard let dto = loadDTO(atPath: r.path) else { return (r, nil) }
      RiskReportSummaryIO.writeMeta(for: dto, reportPath: r.path)
      let summary = RiskReportSummaryIO.readMeta(reportPath: r.path)
      return (r, summary)
    }
  }

  public static func delete(atPath path: String) -> Bool {
    let meta = RiskReportSummaryIO.metaPath(forReportPath: path)
    _ = try? FileManager.default.removeItem(atPath: meta)
    return (try? FileManager.default.removeItem(atPath: path)) != nil
  }

  public static func deleteAll() {
    let items = list()
    for i in items {
      _ = delete(atPath: i.path)
    }
  }
}
