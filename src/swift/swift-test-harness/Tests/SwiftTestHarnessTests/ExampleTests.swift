#if canImport(Testing)
import Testing
import Asn1

@Suite("Asn1 Swift Export Tests")
struct Asn1ExportTests {
    @Test("Asn1 ObjectIdentifier, Tag, and PrintableString via Swift Export")
    func testAsn1SwiftExportRoundTrip() throws {
        let oid = Asn1.objectidentifier.ObjectIdentifier.Companion.shared.fromString(oid: "1.2.840.113549")
        #expect(oid != nil, "OID 1.2.840.113549 should parse cleanly")
        #expect(oid?.toString() == "1.2.840.113549")
        #expect(oid?.asDer() == [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d])

        let tag = Asn1.tag.Tag.Companion.shared.primitive(tag: 0x02)
        #expect(tag.value() == 2)
        #expect(tag.asU8() == 0x02)
        #expect(!tag.isConstructed())

        let ps = Asn1.types.PrintableString.Companion.shared.new(s: "KotlinMania")
        #expect(ps?.asStr() == "KotlinMania")
        #expect(Asn1.types.PrintableString.Companion.shared.new(s: "bad%") == nil)
    }
}
#elseif canImport(XCTest)
import XCTest
import Asn1

final class Asn1ExportTests: XCTestCase {
    func testAsn1SwiftExportRoundTrip() throws {
        let oid = Asn1.objectidentifier.ObjectIdentifier.Companion.shared.fromString(oid: "1.2.840.113549")
        XCTAssertNotNil(oid)
        XCTAssertEqual(oid?.toString(), "1.2.840.113549")
        XCTAssertEqual(oid?.asDer(), [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d])

        let tag = Asn1.tag.Tag.Companion.shared.primitive(tag: 0x02)
        XCTAssertEqual(tag.value(), 2)
        XCTAssertEqual(tag.asU8(), 0x02)
        XCTAssertFalse(tag.isConstructed())

        let ps = Asn1.types.PrintableString.Companion.shared.new(s: "KotlinMania")
        XCTAssertEqual(ps?.asStr(), "KotlinMania")
        XCTAssertNil(Asn1.types.PrintableString.Companion.shared.new(s: "bad%"))
    }
}
#endif
