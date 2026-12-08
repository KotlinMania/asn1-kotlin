// port-lint: tests parser.rs
package io.github.kotlinmania.asn1.parser

import io.github.kotlinmania.asn1.asciiBytes
import io.github.kotlinmania.asn1.bitstring.BitString
import io.github.kotlinmania.asn1.bitstring.OwnedBitString
import io.github.kotlinmania.asn1.concatBytes
import io.github.kotlinmania.asn1.objectidentifier.ObjectIdentifier
import io.github.kotlinmania.asn1.tag.Tag
import io.github.kotlinmania.asn1.tag.TagClass
import io.github.kotlinmania.asn1.types.Asn1BigInt
import io.github.kotlinmania.asn1.types.Asn1BigUint
import io.github.kotlinmania.asn1.types.Asn1BitString
import io.github.kotlinmania.asn1.types.Asn1Bool
import io.github.kotlinmania.asn1.types.Asn1Bytes
import io.github.kotlinmania.asn1.types.Asn1Choice1
import io.github.kotlinmania.asn1.types.Asn1Choice2
import io.github.kotlinmania.asn1.types.Asn1Choice3
import io.github.kotlinmania.asn1.types.Asn1Explicit
import io.github.kotlinmania.asn1.types.Asn1FixedBytes
import io.github.kotlinmania.asn1.types.Asn1I16
import io.github.kotlinmania.asn1.types.Asn1I32
import io.github.kotlinmania.asn1.types.Asn1I64
import io.github.kotlinmania.asn1.types.Asn1I8
import io.github.kotlinmania.asn1.types.Asn1Implicit
import io.github.kotlinmania.asn1.types.Asn1Null
import io.github.kotlinmania.asn1.types.Asn1OctetStringEncoded
import io.github.kotlinmania.asn1.types.Asn1Oid
import io.github.kotlinmania.asn1.types.Asn1Optional
import io.github.kotlinmania.asn1.types.Asn1OwnedBitString
import io.github.kotlinmania.asn1.types.Asn1Readable
import io.github.kotlinmania.asn1.types.Asn1Sequence
import io.github.kotlinmania.asn1.types.Asn1SequenceOf
import io.github.kotlinmania.asn1.types.Asn1Set
import io.github.kotlinmania.asn1.types.Asn1SetOf
import io.github.kotlinmania.asn1.types.Asn1Tlv
import io.github.kotlinmania.asn1.types.Asn1U16
import io.github.kotlinmania.asn1.types.Asn1U64
import io.github.kotlinmania.asn1.types.Asn1U8
import io.github.kotlinmania.asn1.types.BMPString
import io.github.kotlinmania.asn1.types.BigInt
import io.github.kotlinmania.asn1.types.BigUint
import io.github.kotlinmania.asn1.types.Choice1
import io.github.kotlinmania.asn1.types.Choice2
import io.github.kotlinmania.asn1.types.Choice3
import io.github.kotlinmania.asn1.types.DateTime
import io.github.kotlinmania.asn1.types.Enumerated
import io.github.kotlinmania.asn1.types.Explicit
import io.github.kotlinmania.asn1.types.GeneralizedTime
import io.github.kotlinmania.asn1.types.IA5String
import io.github.kotlinmania.asn1.types.Implicit
import io.github.kotlinmania.asn1.types.NumericString
import io.github.kotlinmania.asn1.types.OctetStringEncoded
import io.github.kotlinmania.asn1.types.OwnedBigInt
import io.github.kotlinmania.asn1.types.OwnedBigUint
import io.github.kotlinmania.asn1.types.PrintableString
import io.github.kotlinmania.asn1.types.Sequence
import io.github.kotlinmania.asn1.types.Set
import io.github.kotlinmania.asn1.types.Tlv
import io.github.kotlinmania.asn1.types.UniversalString
import io.github.kotlinmania.asn1.types.UtcTime
import io.github.kotlinmania.asn1.types.Utf8String
import io.github.kotlinmania.asn1.types.VisibleString
import io.github.kotlinmania.asn1.types.X509GeneralizedTime
import io.github.kotlinmania.asn1.ubytes
import io.github.kotlinmania.rustlang.core.result.Result
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

public class ParserInlineTests {
    private fun <T, E> assertParsesCb(
        onParseError: (ParseError) -> E,
        data: List<Pair<Result<T, E>, List<UByte>>>,
        f: (Parser) -> Result<T, E>,
    ) {
        for ((expected, derBytes) in data) {
            val result = parseWithError(derBytes, onParseError, f)
            assertEquals(expected, result)
        }
    }

    private fun <T> assertParses(
        codec: Asn1Readable<T>,
        data: List<Pair<ParseResult<T>, List<UByte>>>,
    ) {
        assertParsesCb({ it }, data) { p -> p.readElement(codec) }
    }

    @Test
    public fun testLifetimes() {
        val result1 = parse(ubytes(0x04, 0x01, 0x00)) { p -> p.readElement(Asn1Bytes) }.unwrap()
        assertEquals(ubytes(0x00), result1)

        val result2 =
            parse(ubytes(0x30, 0x03, 0x04, 0x01, 0x00)) { p ->
                when (val s = p.readElement(Asn1Sequence)) {
                    is Result.Ok -> s.okValue().parse { p1 -> p1.readElement(Asn1Bytes) }
                    is Result.Err -> Result.Err(s.errValue())
                }
            }.unwrap()
        assertEquals(ubytes(0x00), result2)

        val result3 =
            parse(ubytes(0x03, 0x02, 0x00, 0x00)) { p ->
                p.readElement(Asn1BitString).map { it.asBytes() }
            }.unwrap()
        assertEquals(ubytes(0x00), result3)
    }

    @Test
    public fun testParseErrorDebug() {
        val cases =
            listOf(
                Pair(
                    ParseError.new(ParseErrorKind.InvalidValue),
                    "ParseError { kind: InvalidValue }",
                ),
                Pair(
                    ParseError
                        .new(ParseErrorKind.InvalidValue)
                        .addLocation(ParseLocation.Field("Abc::123")),
                    "ParseError { kind: InvalidValue, location: [\"Abc::123\"] }",
                ),
                Pair(
                    ParseError
                        .new(ParseErrorKind.InvalidValue)
                        .addLocation(ParseLocation.Index(12))
                        .addLocation(ParseLocation.Field("Abc::123")),
                    "ParseError { kind: InvalidValue, location: [\"Abc::123\", 12] }",
                ),
            )
        for ((e, expected) in cases) {
            assertEquals(expected, e.toString())
        }
    }

    @Test
    public fun testParseErrorDisplay() {
        val cases =
            listOf(
                Pair(
                    ParseError.new(ParseErrorKind.InvalidValue),
                    "ASN.1 parsing error: invalid value",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.InvalidTag),
                    "ASN.1 parsing error: invalid tag",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.InvalidLength),
                    "ASN.1 parsing error: invalid length",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.InvalidSize(min = 1, max = 5, actual = 0)),
                    "ASN.1 parsing error: invalid container size (expected between 1 and 5, got 0)",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.IntegerOverflow),
                    "ASN.1 parsing error: integer overflow",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.ExtraData),
                    "ASN.1 parsing error: extra data",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.InvalidSetOrdering),
                    "ASN.1 parsing error: SET value was ordered incorrectly",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.EncodedDefault),
                    "ASN.1 parsing error: DEFAULT value was explicitly encoded",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.OidTooLong),
                    "ASN.1 parsing error: OBJECT IDENTIFIER was too large to be stored in rust-asn1's buffer",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.UnknownDefinedBy),
                    "ASN.1 parsing error: DEFINED BY with unknown value",
                ),
                Pair(
                    ParseError.new(ParseErrorKind.ExceededMaxDepth),
                    "ASN.1 parsing error: exceeded maximum nesting depth",
                ),
                Pair(
                    ParseError
                        .new(ParseErrorKind.ShortData(needed = 7))
                        .addLocation(ParseLocation.Field("Abc::123")),
                    "ASN.1 parsing error: short data (needed at least 7 additional bytes)",
                ),
                Pair(
                    ParseError
                        .new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(12u)))
                        .addLocation(ParseLocation.Index(12))
                        .addLocation(ParseLocation.Field("Abc::123")),
                    "ASN.1 parsing error: unexpected tag (got Tag { value: 12, constructed: false, class: Universal })",
                ),
            )
        for ((e, expected) in cases) {
            assertEquals(expected, e.display())
        }
    }

    @Test
    public fun testParseErrorKind() {
        val e = ParseError.new(ParseErrorKind.EncodedDefault)
        assertEquals(ParseErrorKind.EncodedDefault, e.kind())
    }

    @Test
    public fun testStripTlv() {
        val cases =
            listOf<Pair<List<UByte>, ParseResult<Pair<Tlv, List<UByte>>>>>(
                Pair(
                    emptyList(),
                    Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))),
                ),
                Pair(
                    ubytes(0x04),
                    Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))),
                ),
                Pair(
                    ubytes(0x04, 0x82),
                    Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 2))),
                ),
                Pair(
                    ubytes(0x04, 0x03),
                    Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 3))),
                ),
                Pair(
                    ubytes(0x04, 0x03, 'a'.code, 'b'.code),
                    Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))),
                ),
                Pair(
                    ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code),
                    Result.Ok(
                        Pair(
                            Tlv(
                                tag = Tag.primitive(0x04u),
                                data = asciiBytes("abc"),
                                fullData = ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code),
                            ),
                            emptyList(),
                        ),
                    ),
                ),
                Pair(
                    ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code, 0x00, 0x00, 0x00),
                    Result.Ok(
                        Pair(
                            Tlv(
                                tag = Tag.primitive(0x04u),
                                data = asciiBytes("abc"),
                                fullData = ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code),
                            ),
                            ubytes(0x00, 0x00, 0x00),
                        ),
                    ),
                ),
            )
        for ((derBytes, expected) in cases) {
            assertEquals(expected, stripTlv(derBytes))
        }
    }

    @Test
    public fun testParseExtraData() {
        val result = parse(ubytes(0x00)) { Result.Ok(Unit) }
        assertEquals(Result.Err<Unit, ParseError>(ParseError.new(ParseErrorKind.ExtraData)), result)
    }

    @Test
    public fun testPeekTag() {
        val result =
            parse(ubytes(0x02, 0x01, 0x7f)) { p ->
                assertEquals(Tag.primitive(0x02u), p.peekTag())
                p.readElement(Asn1U8)
            }
        assertEquals(Result.Ok<UByte, ParseError>(127u.toUByte()), result)
    }

    private sealed class CustomParseError {
        data class X(
            val value: ULong,
        ) : CustomParseError()

        data class P(
            val value: ParseError,
        ) : CustomParseError()
    }

    @Test
    public fun testErrors() {
        assertParsesCb(
            { e -> CustomParseError.P(e) },
            listOf(
                Pair(Result.Ok(8uL), ubytes(0x02, 0x01, 0x08)),
                Pair(
                    Result.Err(CustomParseError.P(ParseError.new(ParseErrorKind.ShortData(needed = 1)))),
                    ubytes(0x02, 0x01),
                ),
                Pair(Result.Err(CustomParseError.X(7uL)), ubytes(0x02, 0x01, 0x07)),
            ),
        ) { p ->
            when (val r = p.readElement(Asn1U64)) {
                is Result.Ok -> {
                    val v = r.okValue()
                    if (v % 2uL == 0uL) Result.Ok(v) else Result.Err(CustomParseError.X(v))
                }
                is Result.Err -> Result.Err(CustomParseError.P(r.errValue()))
            }
        }
    }

    @Test
    public fun testParseTlv() {
        assertParses(
            Asn1Tlv,
            listOf(
                Pair(
                    Result.Ok(Tlv(Tag.primitive(0x4u), asciiBytes("abc"), ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code))),
                    ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code),
                ),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 2))), ubytes(0x04, 0x03, 'a'.code)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x04)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
                Pair(
                    Result.Ok(Tlv(Tag.new(31u, TagClass.Universal, false), emptyList(), ubytes(0x1f, 0x1f, 0x00))),
                    ubytes(0x1f, 0x1f, 0x00),
                ),
                Pair(
                    Result.Ok(Tlv(Tag.new(128u, TagClass.Universal, false), emptyList(), ubytes(0x1f, 0x81, 0x00, 0x00))),
                    ubytes(0x1f, 0x81, 0x00, 0x00),
                ),
                Pair(
                    Result.Ok(Tlv(Tag.new(0x4001u, TagClass.Universal, false), emptyList(), ubytes(0x1f, 0x81, 0x80, 0x01, 0x00))),
                    ubytes(0x1f, 0x81, 0x80, 0x01, 0x00),
                ),
                Pair(
                    Result.Ok(Tlv(Tag.new(0x01u, TagClass.Application, false), emptyList(), ubytes(0x41, 0x00))),
                    ubytes(0x41, 0x00),
                ),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x1f)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x1f, 0x85)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidTag)), ubytes(0x1f, 0x88, 0x80, 0x80, 0x80, 0x80, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidTag)), ubytes(0x1f, 0x1e, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidTag)), ubytes(0xff, 0x80, 0x84, 0x01, 0x01, 0xa9)),
            ),
        )
    }

    @Test
    public fun testParseNull() {
        assertParses(
            Asn1Null,
            listOf(
                Pair(Result.Ok(Unit), ubytes(0x05, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x05, 0x01, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseBool() {
        assertParses(
            Asn1Bool,
            listOf(
                Pair(Result.Ok(true), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Ok(false), ubytes(0x01, 0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x01, 0x01, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x01, 0x02, 0x00, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x01, 0x02, 0xff, 0x01)),
            ),
        )
    }

    @Test
    public fun testParseOctetString() {
        val a129 = List(129) { 'a'.code.toUByte() }
        val longValue = ByteArray(70_000) { 'a'.code.toByte() }.asUByteList()
        val longDer =
            ByteArray(70_005) { idx ->
                when (idx) {
                    0 -> 0x04
                    1 -> 0x83.toByte()
                    2 -> 0x01
                    3 -> 0x11
                    4 -> 0x70
                    else -> 'a'.code.toByte()
                }
            }.asUByteList()

        assertParses(
            Asn1Bytes,
            listOf(
                Pair(Result.Ok(emptyList()), ubytes(0x04, 0x00)),
                Pair(Result.Ok(ubytes(0x01, 0x02, 0x03)), ubytes(0x04, 0x03, 0x01, 0x02, 0x03)),
                Pair(Result.Ok(a129), concatBytes(ubytes(0x04, 0x81, 0x81), a129)),
                Pair(Result.Ok(longValue), longDer),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidLength)), ubytes(0x04, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidLength)), ubytes(0x04, 0x81, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidLength)), ubytes(0x04, 0x81, 0x01, 0x09)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidLength)), ubytes(0x04, 0x82, 0x00, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidLength)), ubytes(0x04, 0x89, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x04, 0x03, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 65531))), ubytes(0x04, 0x82, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidLength)), ubytes(0x04, 0x83, 0x00, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidLength)), ubytes(0x04, 0x84, 0x00, 0xff, 0xff, 0xff)),
            ),
        )

        // 20,000,000 byte 4-byte length form verified with zero-copy ByteArrayAsUByteList
        val reallyLongDer =
            ByteArray(20_000_006) { idx ->
                when (idx) {
                    0 -> 0x04
                    1 -> 0x84.toByte()
                    2 -> 0x01
                    3 -> 0x31
                    4 -> 0x2d
                    5 -> 0x00
                    else -> 'a'.code.toByte()
                }
            }
        val parsedReallyLong = parseSingle(reallyLongDer.asUByteList(), Asn1Bytes).unwrap()
        assertEquals(20_000_000, parsedReallyLong.size)
        assertTrue(parsedReallyLong.all { it == 'a'.code.toUByte() })

        assertParses(
            Asn1FixedBytes(0),
            listOf(
                Pair(Result.Ok(emptyList()), ubytes(0x04, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x04, 0x02, 0x01, 0x02)),
            ),
        )
        assertParses(
            Asn1FixedBytes(1),
            listOf(
                Pair(Result.Ok(ubytes(2)), ubytes(0x04, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x04, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x04, 0x02, 0x01, 0x02)),
            ),
        )
    }

    @Test
    public fun testOctetStringEncoded() {
        assertParses(
            Asn1OctetStringEncoded(Asn1Bool),
            listOf(
                Pair(Result.Ok(OctetStringEncoded.new(true)), ubytes(0x04, 0x03, 0x01, 0x01, 0xff)),
                Pair(Result.Ok(OctetStringEncoded.new(false)), ubytes(0x04, 0x03, 0x01, 0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x03u)))), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x02u)))), ubytes(0x04, 0x02, 0x02, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseIntI64() {
        assertParses(
            Asn1I64,
            listOf(
                Pair(Result.Ok(0L), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(127L), ubytes(0x02, 0x01, 0x7f)),
                Pair(Result.Ok(128L), ubytes(0x02, 0x02, 0x00, 0x80)),
                Pair(Result.Ok(256L), ubytes(0x02, 0x02, 0x01, 0x00)),
                Pair(Result.Ok(-128L), ubytes(0x02, 0x01, 0x80)),
                Pair(Result.Ok(-129L), ubytes(0x02, 0x02, 0xff, 0x7f)),
                Pair(Result.Ok(-256L), ubytes(0x02, 0x02, 0xff, 0x00)),
                Pair(Result.Ok(Long.MAX_VALUE), ubytes(0x02, 0x08, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x3u)))), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x02, 0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x09, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x02, 0xff, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x09, 0x00, 0xd0, 0x07, 0x04, 0x00, 0x03, 0x31, 0x31, 0x00)),
            ),
        )
    }

    @Test
    public fun parseIntU64() {
        assertParses(
            Asn1U64,
            listOf(
                Pair(Result.Ok(ULong.MAX_VALUE), ubytes(0x02, 0x09, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x09, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseIntI32() {
        assertParses(
            Asn1I32,
            listOf(
                Pair(Result.Ok(0), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(127), ubytes(0x02, 0x01, 0x7f)),
                Pair(Result.Ok(128), ubytes(0x02, 0x02, 0x00, 0x80)),
                Pair(Result.Ok(256), ubytes(0x02, 0x02, 0x01, 0x00)),
                Pair(Result.Ok(-128), ubytes(0x02, 0x01, 0x80)),
                Pair(Result.Ok(-129), ubytes(0x02, 0x02, 0xff, 0x7f)),
                Pair(Result.Ok(-256), ubytes(0x02, 0x02, 0xff, 0x00)),
                Pair(Result.Ok(Int.MAX_VALUE), ubytes(0x02, 0x04, 0x7f, 0xff, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x3u)))), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x02, 0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x09, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x05, 0x00, 0x00, 0x00, 0x00, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x02, 0xff, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseIntU16() {
        assertParses(
            Asn1U16,
            listOf(
                Pair(Result.Ok(0u.toUShort()), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(1u.toUShort()), ubytes(0x02, 0x01, 0x01)),
                Pair(Result.Ok(256u.toUShort()), ubytes(0x02, 0x02, 0x01, 0x00)),
                Pair(Result.Ok(65535u.toUShort()), ubytes(0x02, 0x03, 0x00, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x03, 0x01, 0x00, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseIntI16() {
        assertParses(
            Asn1I16,
            listOf(
                Pair(Result.Ok(0.toShort()), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(1.toShort()), ubytes(0x02, 0x01, 0x01)),
                Pair(Result.Ok((-256).toShort()), ubytes(0x02, 0x02, 0xff, 0x00)),
                Pair(Result.Ok((-1).toShort()), ubytes(0x02, 0x01, 0xff)),
                Pair(Result.Ok((-32768).toShort()), ubytes(0x02, 0x02, 0x80, 0x00)),
                Pair(Result.Ok(32767.toShort()), ubytes(0x02, 0x02, 0x7f, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x03, 0x80, 0x00, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseIntI8() {
        assertParses(
            Asn1I8,
            listOf(
                Pair(Result.Ok(0.toByte()), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(127.toByte()), ubytes(0x02, 0x01, 0x7f)),
                Pair(Result.Ok((-128).toByte()), ubytes(0x02, 0x01, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x02, 0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseIntU8() {
        assertParses(
            Asn1U8,
            listOf(
                Pair(Result.Ok(0u.toUByte()), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(127u.toUByte()), ubytes(0x02, 0x01, 0x7f)),
                Pair(Result.Ok(255u.toUByte()), ubytes(0x02, 0x02, 0x00, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow)), ubytes(0x02, 0x02, 0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x01, 0x80)),
            ),
        )
    }

    @Test
    public fun testParseBiguint() {
        assertParses(
            Asn1BigUint,
            listOf(
                Pair(Result.Ok(BigUint.new(ubytes(0x00))!!), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(BigUint.new(ubytes(0x00, 0xff))!!), ubytes(0x02, 0x02, 0x00, 0xff)),
                Pair(
                    Result.Ok(BigUint.new(ubytes(0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))!!),
                    ubytes(0x02, 0x0d, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x01, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x02, 0xff, 0x80)),
            ),
        )
    }

    @Test
    public fun testParseOwnedbiguint() {
        assertParses(
            OwnedBigUint,
            listOf(
                Pair(Result.Ok(OwnedBigUint.new(ubytes(0x00).toMutableList())!!), ubytes(0x02, 0x01, 0x00)),
                Pair(Result.Ok(OwnedBigUint.new(ubytes(0x00, 0xff).toMutableList())!!), ubytes(0x02, 0x02, 0x00, 0xff)),
                Pair(
                    Result.Ok(OwnedBigUint.new(ubytes(0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff).toMutableList())!!),
                    ubytes(0x02, 0x0d, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x01, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x02, 0xff, 0x80)),
            ),
        )
    }

    @Test
    public fun testParseBigint() {
        assertParses(
            Asn1BigInt,
            listOf(
                Pair(Result.Ok(BigInt.new(ubytes(0x80))!!), ubytes(0x02, 0x01, 0x80)),
                Pair(Result.Ok(BigInt.new(ubytes(0xff))!!), ubytes(0x02, 0x01, 0xff)),
                Pair(Result.Ok(BigInt.new(ubytes(0x00, 0xff, 0xff))!!), ubytes(0x02, 0x03, 0x00, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x02, 0xff, 0xff)),
                Pair(
                    Result.Ok(BigInt.new(ubytes(0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))!!),
                    ubytes(0x02, 0x0c, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseOwnedBigint() {
        assertParses(
            OwnedBigInt,
            listOf(
                Pair(Result.Ok(OwnedBigInt.new(ubytes(0x80).toMutableList())!!), ubytes(0x02, 0x01, 0x80)),
                Pair(Result.Ok(OwnedBigInt.new(ubytes(0xff).toMutableList())!!), ubytes(0x02, 0x01, 0xff)),
                Pair(Result.Ok(OwnedBigInt.new(ubytes(0x00, 0xff, 0xff).toMutableList())!!), ubytes(0x02, 0x03, 0x00, 0xff, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x02, 0xff, 0xff)),
                Pair(
                    Result.Ok(OwnedBigInt.new(ubytes(0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff).toMutableList())!!),
                    ubytes(0x02, 0x0c, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x02, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseObjectIdentifier() {
        assertParses(
            Asn1Oid,
            listOf(
                Pair(Result.Ok(ObjectIdentifier.fromString("2.5")!!), ubytes(0x06, 0x01, 0x55)),
                Pair(Result.Ok(ObjectIdentifier.fromString("2.5.2")!!), ubytes(0x06, 0x02, 0x55, 0x02)),
                Pair(Result.Ok(ObjectIdentifier.fromString("1.2.840.113549")!!), ubytes(0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d)),
                Pair(Result.Ok(ObjectIdentifier.fromString("1.2.3.4")!!), ubytes(0x06, 0x03, 0x2a, 0x03, 0x04)),
                Pair(Result.Ok(ObjectIdentifier.fromString("1.2.840.133549.1.1.5")!!), ubytes(0x06, 0x09, 0x2a, 0x86, 0x48, 0x88, 0x93, 0x2d, 0x01, 0x01, 0x05)),
                Pair(Result.Ok(ObjectIdentifier.fromString("2.100.3")!!), ubytes(0x06, 0x03, 0x81, 0x34, 0x03)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x06, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x06, 0x07, 0x55, 0x02, 0xc0, 0x80, 0x80, 0x80, 0x80)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x06, 0x02, 0x2a, 0x86)),
            ),
        )
    }

    @Test
    public fun testParseBitString() {
        assertParses(
            Asn1BitString,
            listOf(
                Pair(Result.Ok(BitString.new(emptyList(), 0u)!!), ubytes(0x03, 0x01, 0x00)),
                Pair(Result.Ok(BitString.new(ubytes(0x00), 7u)!!), ubytes(0x03, 0x02, 0x07, 0x00)),
                Pair(Result.Ok(BitString.new(ubytes(0x80), 7u)!!), ubytes(0x03, 0x02, 0x07, 0x80)),
                Pair(Result.Ok(BitString.new(ubytes(0x81, 0xf0), 4u)!!), ubytes(0x03, 0x03, 0x04, 0x81, 0xf0)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x02, 0x07, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x02, 0x07, 0x40)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x02, 0x08, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseOwnedBitString() {
        assertParses(
            Asn1OwnedBitString,
            listOf(
                Pair(Result.Ok(OwnedBitString.new(emptyList(), 0u)!!), ubytes(0x03, 0x01, 0x00)),
                Pair(Result.Ok(OwnedBitString.new(ubytes(0x00), 7u)!!), ubytes(0x03, 0x02, 0x07, 0x00)),
                Pair(Result.Ok(OwnedBitString.new(ubytes(0x80), 7u)!!), ubytes(0x03, 0x02, 0x07, 0x80)),
                Pair(Result.Ok(OwnedBitString.new(ubytes(0x81, 0xf0), 4u)!!), ubytes(0x03, 0x03, 0x04, 0x81, 0xf0)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x02, 0x07, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x02, 0x07, 0x40)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x03, 0x02, 0x08, 0x00)),
            ),
        )
    }

    @Test
    public fun testParsePrintableString() {
        assertParses(
            PrintableString,
            listOf(
                Pair(Result.Ok(PrintableString.new("abc")!!), concatBytes(ubytes(0x13, 0x03), asciiBytes("abc"))),
                Pair(Result.Ok(PrintableString.new(")")!!), concatBytes(ubytes(0x13, 0x01), asciiBytes(")"))),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x13, 0x03, 'a'.code, 'b'.code, 0x00)),
            ),
        )
    }

    @Test
    public fun testParseNumericString() {
        assertParses(
            NumericString,
            listOf(
                Pair(Result.Ok(NumericString.new("123")!!), concatBytes(ubytes(0x12, 0x03), asciiBytes("123"))),
                Pair(Result.Ok(NumericString.new("1 2")!!), concatBytes(ubytes(0x12, 0x03), asciiBytes("1 2"))),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), concatBytes(ubytes(0x12, 0x03), asciiBytes("12a"))),
            ),
        )
    }

    @Test
    public fun testParseIa5string() {
        assertParses(
            IA5String,
            listOf(
                Pair(Result.Ok(IA5String.new("abc")!!), concatBytes(ubytes(0x16, 0x03), asciiBytes("abc"))),
                Pair(Result.Ok(IA5String.new(")")!!), concatBytes(ubytes(0x16, 0x01), asciiBytes(")"))),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x16, 0x03, 'a'.code, 'b'.code, 0xff)),
            ),
        )
    }

    @Test
    public fun testParseUtf8string() {
        assertParses(
            Utf8String,
            listOf(
                Pair(Result.Ok(Utf8String.new("abc")), concatBytes(ubytes(0x0c, 0x03), asciiBytes("abc"))),
                Pair(Result.Ok(Utf8String.new(")")), concatBytes(ubytes(0x0c, 0x01), asciiBytes(")"))),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x0c, 0x01, 0xff)),
            ),
        )
    }

    @Test
    public fun testParseVisiblestring() {
        assertParses(
            VisibleString,
            listOf(
                Pair(Result.Ok(VisibleString.new("abc")!!), concatBytes(ubytes(0x1a, 0x03), asciiBytes("abc"))),
                Pair(Result.Ok(VisibleString.new(")")!!), concatBytes(ubytes(0x1a, 0x01), asciiBytes(")"))),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1a, 0x01, '\n'.code)),
            ),
        )
    }

    @Test
    public fun testParseBmpstring() {
        val abc = ubytes(0x00, 'a'.code, 0x00, 'b'.code, 0x00, 'c'.code)
        assertParses(
            BMPString,
            listOf(
                Pair(Result.Ok(BMPString.new(abc)!!), concatBytes(ubytes(0x1e, 0x06), abc)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1e, 0x01, 'a'.code)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1e, 0x04, 0xde, '|'.code, 'X'.code, '@'.code)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1e, 0x02, 0xde, 'X'.code)),
            ),
        )
    }

    @Test
    public fun testParseUniversalstring() {
        val abc = ubytes(0x00, 0x00, 0x00, 'a'.code, 0x00, 0x00, 0x00, 'b'.code, 0x00, 0x00, 0x00, 'c'.code)
        assertParses(
            UniversalString,
            listOf(
                Pair(Result.Ok(UniversalString.new(abc)!!), concatBytes(ubytes(0x1c, 0x0c), abc)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1c, 0x01, 'a'.code)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1c, 0x02, 'a'.code, 'b'.code)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1c, 0x03, 'a'.code, 'b'.code, 'c'.code)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x1c, 0x04, 0x96, 0x8c, 0xea, 'U'.code)),
            ),
        )
    }

    @Test
    public fun testParseUtctime() {
        fun utc(s: String): List<UByte> = concatBytes(ubytes(0x17, s.length), asciiBytes(s))
        assertParses(
            UtcTime,
            listOf(
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("910506164540-0700")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("910506164540+0730")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("5105062345+0000")),
                Pair(Result.Ok(UtcTime.new(DateTime.new(1991u, 5u, 6u, 23u, 45u, 40u).unwrap()).unwrap()), utc("910506234540Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("9105062345Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("5105062345Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("a10506234540Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("91a506234540Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("9105a6234540Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("910506a34540Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("910506334a40Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("91050633444aZ")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("910506334461Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("910506334400Za")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("000100000000Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("101302030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100002030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100100030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100132030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100231030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100102240405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100102036005Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100102030460Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("-100102030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("10-0102030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("10-0002030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("1001-02030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("100102-030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("10010203-0410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("1001020304-10Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("18102813516Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("18102813516+0730")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), utc("4912311047-2026")),
            ),
        )
    }

    @Test
    public fun testX509Generalizedtime() {
        fun gt(s: String): List<UByte> = concatBytes(ubytes(0x18, s.length), asciiBytes(s))
        assertParses(
            X509GeneralizedTime,
            listOf(
                Pair(Result.Ok(X509GeneralizedTime.new(DateTime.new(2010u, 1u, 2u, 3u, 4u, 5u).unwrap()).unwrap()), gt("20100102030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405+0607")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405-0607")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100602030405-0607")),
                Pair(Result.Ok(X509GeneralizedTime.new(DateTime.new(2000u, 2u, 29u, 3u, 4u, 5u).unwrap()).unwrap()), gt("20000229030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("00000100000000Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20101302030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100002030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100100030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100132030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100231030405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102240405Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102036005Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030460Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("-20100102030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("2010-0102030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("2010-0002030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("201001-02030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102-030410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("2010010203-0410Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("201001020304-10Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100631030405-0607")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20000230030405-0607")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("19000229030405-0607")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("19000228030405-3007")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("19000228030405-2367")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("19000228030405Z ")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.123456Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.123456")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("-1\n110723459+1002")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("0 1204000060Z")),
            ),
        )
    }

    @Test
    public fun testGeneralizedTime() {
        fun gt(s: String): List<UByte> = concatBytes(ubytes(0x18, s.length), asciiBytes(s))
        assertParses(
            GeneralizedTime,
            listOf(
                Pair(Result.Ok(GeneralizedTime.new(DateTime.new(2010u, 1u, 2u, 3u, 4u, 5u).unwrap(), 123_456_000u).unwrap()), gt("20100102030405.123456Z")),
                Pair(Result.Ok(GeneralizedTime.new(DateTime.new(2010u, 1u, 2u, 3u, 4u, 5u).unwrap(), null).unwrap()), gt("20100102030405Z")),
                Pair(Result.Ok(GeneralizedTime.new(DateTime.new(2010u, 1u, 2u, 3u, 4u, 5u).unwrap(), 12_375_600u).unwrap()), gt("20100102030405.0123756Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.10Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.0123456789Z")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.123456")),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), gt("20100102030405.Z")),
            ),
        )
    }

    @Test
    public fun testEnumerated() {
        assertParses(
            Enumerated,
            listOf(
                Pair(Result.Ok(Enumerated.new(12u)), ubytes(0x0a, 0x01, 0x0c)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidValue)), ubytes(0x0a, 0x09, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff)),
            ),
        )
    }

    @Test
    public fun testParseSequence() {
        assertParses(
            Asn1Sequence,
            listOf(
                Pair(Result.Ok(Sequence.new(ubytes(0x02, 0x01, 0x01, 0x02, 0x01, 0x02))), ubytes(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x30, 0x04, 0x02, 0x01, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ExtraData)), ubytes(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00)),
            ),
        )
    }

    @Test
    public fun testSequenceParse() {
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(Pair(1L, 2L)), ubytes(0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x30, 0x03, 0x02, 0x01, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ExtraData)), ubytes(0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00)),
            ),
        ) { p ->
            when (val seq = p.readElement(Asn1Sequence)) {
                is Result.Ok ->
                    seq.okValue().parse { p1 ->
                        val a =
                            when (val r1 = p1.readElement(Asn1I64)) {
                                is Result.Ok -> r1.okValue()
                                is Result.Err -> return@parse Result.Err(r1.errValue())
                            }
                        val b =
                            when (val r2 = p1.readElement(Asn1I64)) {
                                is Result.Ok -> r2.okValue()
                                is Result.Err -> return@parse Result.Err(r2.errValue())
                            }
                        Result.Ok(Pair(a, b))
                    }
                is Result.Err -> Result.Err(seq.errValue())
            }
        }
    }

    @Test
    public fun testParseIsEmpty() {
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(listOf(1L, 2L, 3L)), ubytes(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
                Pair(Result.Ok(emptyList()), ubytes(0x30, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x30, 0x02, 0x02, 0x01)),
            ),
        ) { p ->
            when (val seq = p.readElement(Asn1Sequence)) {
                is Result.Ok ->
                    seq.okValue().parse { p1 ->
                        val out = mutableListOf<Long>()
                        while (!p1.isEmpty()) {
                            when (val r = p1.readElement(Asn1I64)) {
                                is Result.Ok -> out.add(r.okValue())
                                is Result.Err -> return@parse Result.Err(r.errValue())
                            }
                        }
                        Result.Ok(out)
                    }
                is Result.Err -> Result.Err(seq.errValue())
            }
        }
    }

    @Test
    public fun testParseSequenceOf() {
        val codec = Asn1SequenceOf.readable(Asn1I64)
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(listOf(1L, 2L, 3L)), ubytes(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
                Pair(Result.Ok(emptyList()), ubytes(0x30, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1)).addLocation(ParseLocation.Index(0))), ubytes(0x30, 0x02, 0x02, 0x01)),
            ),
        ) { p ->
            p.readElement(codec).map { it.toList() }
        }
    }

    @Test
    public fun testSequenceOfConstrainedLengths() {
        val minOnly = Asn1SequenceOf.readable(Asn1I64, minLen = 1)
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(listOf(1L, 2L, 3L)), ubytes(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidSize(min = 1, max = Int.MAX_VALUE, actual = 0))), ubytes(0x30, 0x00)),
            ),
        ) { p ->
            p.readElement(minOnly).map { it.toList() }
        }

        val minAndMax = Asn1SequenceOf.readable(Asn1I64, minLen = 1, maxLen = 2)
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidSize(min = 1, max = 2, actual = 3))), ubytes(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidSize(min = 1, max = 2, actual = 0))), ubytes(0x30, 0x00)),
                Pair(Result.Ok(listOf(3L, 1L)), ubytes(0x30, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x01)),
            ),
        ) { p ->
            p.readElement(minAndMax).map { it.toList() }
        }
    }

    @Test
    public fun testParseSet() {
        assertParses(
            Asn1Set,
            listOf(
                Pair(Result.Ok(Set.new(ubytes(0x02, 0x01, 0x01, 0x02, 0x01, 0x02))), ubytes(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x31, 0x04, 0x02, 0x01, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ExtraData)), ubytes(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidSetOrdering).addLocation(ParseLocation.Index(1))), ubytes(0x31, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x01)),
                Pair(Result.Ok(Set.new(ubytes(0x02, 0x01, 0x01, 0x02, 0x01, 0x02))), ubytes(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidSetOrdering).addLocation(ParseLocation.Index(1))), ubytes(0x31, 0x06, 0x02, 0x01, 0x02, 0x02, 0x01, 0x01)),
            ),
        )
    }

    @Test
    public fun testSetParse() {
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(Pair(1L, 2L)), ubytes(0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x31, 0x03, 0x02, 0x01, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1)).addLocation(ParseLocation.Index(2))), ubytes(0x31, 0x07, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidSetOrdering).addLocation(ParseLocation.Index(1))), ubytes(0x31, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x01)),
            ),
        ) { p ->
            when (val set = p.readElement(Asn1Set)) {
                is Result.Ok ->
                    set.okValue().parse { p1 ->
                        val a =
                            when (val r1 = p1.readElement(Asn1I64)) {
                                is Result.Ok -> r1.okValue()
                                is Result.Err -> return@parse Result.Err(r1.errValue())
                            }
                        val b =
                            when (val r2 = p1.readElement(Asn1I64)) {
                                is Result.Ok -> r2.okValue()
                                is Result.Err -> return@parse Result.Err(r2.errValue())
                            }
                        Result.Ok(Pair(a, b))
                    }
                is Result.Err -> Result.Err(set.errValue())
            }
        }
    }

    @Test
    public fun testParseIsEmptySet() {
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(listOf(1L, 2L, 3L)), ubytes(0x31, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
                Pair(Result.Ok(emptyList()), ubytes(0x31, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1)).addLocation(ParseLocation.Index(0))), ubytes(0x31, 0x02, 0x02, 0x01)),
            ),
        ) { p ->
            when (val set = p.readElement(Asn1Set)) {
                is Result.Ok ->
                    set.okValue().parse { p1 ->
                        val out = mutableListOf<Long>()
                        while (!p1.isEmpty()) {
                            when (val r = p1.readElement(Asn1I64)) {
                                is Result.Ok -> out.add(r.okValue())
                                is Result.Err -> return@parse Result.Err(r.errValue())
                            }
                        }
                        Result.Ok(out)
                    }
                is Result.Err -> Result.Err(set.errValue())
            }
        }
    }

    @Test
    public fun parseSetOf() {
        val codec = Asn1SetOf.readable(Asn1U64)
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(listOf(1uL, 2uL, 3uL)), ubytes(0x31, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
                Pair(Result.Ok(emptyList()), ubytes(0x31, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.InvalidSetOrdering).addLocation(ParseLocation.Index(1))), ubytes(0x31, 0x06, 0x02, 0x01, 0x03, 0x02, 0x01, 0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1)).addLocation(ParseLocation.Index(0))), ubytes(0x31, 0x01, 0x02)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x1u))).addLocation(ParseLocation.Index(0))), ubytes(0x31, 0x02, 0x01, 0x00)),
            ),
        ) { p ->
            p.readElement(codec).map { it.toList() }
        }
    }

    @Test
    public fun testParseOptional() {
        val optBool = Asn1Optional.of(Asn1Bool)
        val optI64 = Asn1Optional.of(Asn1I64)
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(Pair<Boolean?, Long?>(true, null)), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Ok(Pair<Boolean?, Long?>(false, null)), ubytes(0x01, 0x01, 0x00)),
                Pair(Result.Ok(Pair<Boolean?, Long?>(null, 18L)), ubytes(0x02, 0x01, 0x12)),
                Pair(Result.Ok(Pair<Boolean?, Long?>(true, 18L)), ubytes(0x01, 0x01, 0xff, 0x02, 0x01, 0x12)),
                Pair(Result.Ok(Pair<Boolean?, Long?>(null, null)), emptyList()),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x01)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x02)),
            ),
        ) { p ->
            val a =
                when (val r1 = p.readElement(optBool)) {
                    is Result.Ok -> r1.okValue()
                    is Result.Err -> return@assertParsesCb Result.Err(r1.errValue())
                }
            val b =
                when (val r2 = p.readElement(optI64)) {
                    is Result.Ok -> r2.okValue()
                    is Result.Err -> return@assertParsesCb Result.Err(r2.errValue())
                }
            Result.Ok(Pair(a, b))
        }

        assertParses(
            Asn1Optional.of(Asn1Tlv),
            listOf(
                Pair(Result.Ok(Tlv(Tag.primitive(0x4u), asciiBytes("abc"), ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code))), ubytes(0x04, 0x03, 'a'.code, 'b'.code, 'c'.code)),
                Pair(Result.Ok(null), emptyList()),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), ubytes(0x04)),
            ),
        )

        assertParses(
            Asn1Optional.of(Asn1Choice2.of(Asn1U64, Asn1Bool)),
            listOf(
                Pair(Result.Ok(null), emptyList()),
                Pair(Result.Ok(Choice2.ChoiceA(17uL)), ubytes(0x02, 0x01, 0x11)),
                Pair(Result.Ok(Choice2.ChoiceB(true)), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ExtraData)), ubytes(0x03, 0x00)),
            ),
        )
    }

    @Test
    public fun testChoice1() {
        assertParses(
            Asn1Choice1.of(Asn1Bool),
            listOf(
                Pair(Result.Ok(Choice1.ChoiceA(true)), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x03u)))), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
            ),
        )
    }

    @Test
    public fun testChoice2() {
        assertParses(
            Asn1Choice2.of(Asn1Bool, Asn1I64),
            listOf(
                Pair(Result.Ok(Choice2.ChoiceA(true)), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Ok(Choice2.ChoiceB(18L)), ubytes(0x02, 0x01, 0x12)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x03u)))), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
            ),
        )
    }

    @Test
    public fun testChoice3() {
        assertParses(
            Asn1Choice3.of(Asn1Bool, Asn1I64, Asn1Null),
            listOf(
                Pair(Result.Ok(Choice3.ChoiceA(true)), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Ok(Choice3.ChoiceB(18L)), ubytes(0x02, 0x01, 0x12)),
                Pair(Result.Ok(Choice3.ChoiceC(Unit)), ubytes(0x05, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x03u)))), ubytes(0x03, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
            ),
        )
    }

    @Test
    public fun testParseImplicit() {
        assertParses(
            Asn1Implicit.of(2u, Asn1Bool),
            listOf(
                Pair(Result.Ok(Implicit.new(true)), ubytes(0x82, 0x01, 0xff)),
                Pair(Result.Ok(Implicit.new(false)), ubytes(0x82, 0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x01u)))), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x02u)))), ubytes(0x02, 0x01, 0xff)),
            ),
        )
        assertParses(
            Asn1Implicit.of(2u, Asn1Sequence),
            listOf(
                Pair(Result.Ok(Implicit.new(Sequence.new(asciiBytes("abc")))), concatBytes(ubytes(0xa2, 0x03), asciiBytes("abc"))),
                Pair(Result.Ok(Implicit.new(Sequence.new(emptyList()))), ubytes(0xa2, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x01u)))), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x02u)))), ubytes(0x02, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
            ),
        )
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(true), ubytes(0x82, 0x01, 0xff)),
                Pair(Result.Ok(false), ubytes(0x82, 0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x01u)))), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x02u)))), ubytes(0x02, 0x01, 0xff)),
            ),
        ) { p ->
            p.readImplicitElement(2u, Asn1Bool)
        }
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(Sequence.new(asciiBytes("abc"))), concatBytes(ubytes(0xa2, 0x03), asciiBytes("abc"))),
                Pair(Result.Ok(Sequence.new(emptyList())), ubytes(0xa2, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x01u)))), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x02u)))), ubytes(0x02, 0x01, 0xff)),
            ),
        ) { p ->
            p.readImplicitElement(2u, Asn1Sequence)
        }
    }

    @Test
    public fun testParseExplicit() {
        assertParses(
            Asn1Explicit.of(2u, Asn1Bool),
            listOf(
                Pair(Result.Ok(Explicit.new(true)), ubytes(0xa2, 0x03, 0x01, 0x01, 0xff)),
                Pair(Result.Ok(Explicit.new(false)), ubytes(0xa2, 0x03, 0x01, 0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x01u)))), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x02u)))), ubytes(0x02, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x03u)))), ubytes(0xa2, 0x03, 0x03, 0x01, 0xff)),
            ),
        )
        assertParsesCb(
            { it },
            listOf(
                Pair(Result.Ok(true), ubytes(0xa2, 0x03, 0x01, 0x01, 0xff)),
                Pair(Result.Ok(false), ubytes(0xa2, 0x03, 0x01, 0x01, 0x00)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1))), emptyList()),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x01u)))), ubytes(0x01, 0x01, 0xff)),
                Pair(Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x03u)))), ubytes(0xa2, 0x03, 0x03, 0x01, 0xff)),
            ),
        ) { p ->
            p.readExplicitElement(2u, Asn1Bool)
        }
    }

    @Test
    public fun testParseBox() {
        assertParses(Asn1U8, listOf(Pair(Result.Ok(12u.toUByte()), ubytes(0x02, 0x01, 0x0c))))
        assertParses(Asn1I32, listOf(Pair(Result.Ok(0), ubytes(0x02, 0x01, 0x00))))
    }
}
