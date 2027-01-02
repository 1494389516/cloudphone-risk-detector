import XCTest
@testable import CloudPhoneRiskKit

final class RemoteConfigFreshnessTests: XCTestCase {
    private func provider(cache: ConfigCaching) throws -> RemoteConfigProvider {
        RemoteConfigProvider(
            configURL: try XCTUnwrap(URL(string: "https://example.invalid/config.json")),
            remoteEnabled: false, cache: cache
        )
    }

    func testAgeIsUnknownBeforeFirstSuccessfulFetch() throws {
        let provider = try provider(cache: ConfigCache.inMemoryCache())
        XCTAssertTrue(provider.isConfigStale)
        XCTAssertEqual(provider.configAge, .infinity)
        XCTAssertEqual(provider.configAgeSecondsForDiagnostics, "unknown")
    }

    func testFallbackDoesNotKeepPreviousFetchTime() throws {
        let cache = ConfigCache.inMemoryCache()
        cache.save(.default, verifiedByServer: true)
        let provider = try provider(cache: cache)
        XCTAssertFalse(provider.isConfigStale)
        XCTAssertNotNil(Int(provider.configAgeSecondsForDiagnostics))

        cache.clear()
        provider.reloadCachedConfigTrustState()
        XCTAssertTrue(provider.isConfigStale)
        XCTAssertEqual(provider.configAge, .infinity)
    }
}
