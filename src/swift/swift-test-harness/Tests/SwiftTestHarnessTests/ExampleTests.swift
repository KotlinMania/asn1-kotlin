#if canImport(Testing)
import Testing
import Asn1

@Suite("Asn1 Swift Export Tests")
struct Asn1ExportTests {
    @Test("Asn1 swift module imported cleanly")
    func testSwiftModuleLoads() throws {
        #expect(Bool(true), "Asn1 swift module imported cleanly")
    }
}
#elseif canImport(XCTest)
import XCTest
import Asn1

final class Asn1ExportTests: XCTestCase {
    func testSwiftModuleLoads() throws {
        XCTAssertTrue(true, "Asn1 swift module imported cleanly")
    }
}
#endif
