// port-lint: tests types.rs
package io.github.kotlinmania.asn1.types

import io.github.kotlinmania.asn1.asciiBytes
import io.github.kotlinmania.asn1.bitstring.BitString
import io.github.kotlinmania.asn1.objectidentifier.ObjectIdentifier
import io.github.kotlinmania.asn1.parser.Depth
import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.parser.Parser
import io.github.kotlinmania.asn1.parser.parseSingle
import io.github.kotlinmania.asn1.tag.Tag
import io.github.kotlinmania.asn1.ubytes
import io.github.kotlinmania.asn1.writer.write
import io.github.kotlinmania.asn1.writer.writeSingle
import io.github.kotlinmania.rustlang.core.result.Result
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

public class TypesInlineTests {
    @Test
    public fun testOctetStringEncoded() {
        assertEquals(12, OctetStringEncoded.new(12).get())
        assertEquals(12, OctetStringEncoded.new(12).intoInner())
    }

    @Test
    public fun testPrintableStringNew() {
        assertNotNull(PrintableString.new("abc"))
        assertNotNull(PrintableString.new(""))
        assertNotNull(PrintableString.new(" "))
        assertNull(PrintableString.new("%"))
        assertNull(PrintableString.new("\u0000"))
    }

    @Test
    public fun testPrintableStringAsStr() {
        assertEquals("abc", PrintableString.new("abc")!!.asStr())
    }

    @Test
    public fun testNumericStringNew() {
        assertNotNull(NumericString.new("123"))
        assertNotNull(NumericString.new(""))
        assertNotNull(NumericString.new("12 34"))
        assertNull(NumericString.new("abc"))
        assertNull(NumericString.new("1-2"))
    }

    @Test
    public fun testNumericStringAsStr() {
        assertEquals("123", NumericString.new("123")!!.asStr())
    }

    @Test
    public fun testIa5stringNew() {
        assertNotNull(IA5String.new("abc"))
        assertNotNull(IA5String.new(""))
        assertNotNull(IA5String.new(" "))
        assertNotNull(IA5String.new("%"))
        assertNull(IA5String.new("😄"))
    }

    @Test
    public fun testIa5stringAsStr() {
        assertEquals("abc", IA5String.new("abc")!!.asStr())
    }

    @Test
    public fun testUtf8stringAsStr() {
        assertEquals("abc", Utf8String.new("abc").asStr())
    }

    @Test
    public fun testVisiblestringNew() {
        assertNotNull(VisibleString.new(""))
        assertNotNull(VisibleString.new("abc"))
        assertNull(VisibleString.new("\n"))
    }

    @Test
    public fun testVisiblestringAsStr() {
        assertEquals("abc", VisibleString.new("abc")!!.asStr())
    }

    @Test
    public fun testTlvTagBytes() {
        val tlv = parseSingle(ubytes(0x01, 0x03, 'a'.code, 'b'.code, 'c'.code), Asn1Tlv).unwrap()
        assertEquals(ubytes(0x01), tlv.tagBytes())
        val tlvLong = parseSingle(ubytes(0x1f, 0x1f, 0x03, 'a'.code, 'b'.code, 'c'.code), Asn1Tlv).unwrap()
        assertEquals(ubytes(0x1f, 0x1f), tlvLong.tagBytes())
    }

    @Test
    public fun testTlvData() {
        val tlv = parseSingle(ubytes(0x01, 0x03, 'a'.code, 'b'.code, 'c'.code), Asn1Tlv).unwrap()
        assertEquals(asciiBytes("abc"), tlv.data())
    }

    @Test
    public fun testTlvFullData() {
        val tlv = parseSingle(ubytes(0x01, 0x03, 'a'.code, 'b'.code, 'c'.code), Asn1Tlv).unwrap()
        assertEquals(ubytes(0x01, 0x03, 'a'.code, 'b'.code, 'c'.code), tlv.fullData())
    }

    @Test
    public fun testTlvParse() {
        val tlv =
            Tlv(
                tag = Tag.primitive(0x2u),
                data = ubytes(0x03),
                fullData = ubytes(0x02, 0x01, 0x03),
            )
        assertEquals(Result.Ok(3uL), tlv.parse(Asn1U64))
        assertEquals(
            Result.Err<List<UByte>, ParseError>(ParseError.new(ParseErrorKind.UnexpectedTag(actual = Tag.primitive(0x2u)))),
            tlv.parse(Asn1Bytes),
        )
    }

    @Test
    public fun testBiguintAsBytes() {
        assertEquals(ubytes(0x01), BigUint.new(ubytes(0x01))!!.asBytes())
        assertEquals(ubytes(0x01), OwnedBigUint.new(ubytes(0x01).toMutableList())!!.asBytes())
    }

    @Test
    public fun testBigintAsBytes() {
        assertEquals(ubytes(0x01), BigInt.new(ubytes(0x01))!!.asBytes())
        assertEquals(ubytes(0x01), OwnedBigInt.new(ubytes(0x01).toMutableList())!!.asBytes())
    }

    @Test
    public fun testBigintBitLength() {
        val cases =
            listOf(
                Pair(0, 0),
                Pair(1, 1),
                Pair(2, 2),
                Pair(3, 2),
                Pair(127, 7),
                Pair(128, 8),
                Pair(255, 8),
                Pair(256, 9),
                Pair(65535, 16),
                Pair(65536, 17),
                Pair(-1, 1),
                Pair(-2, 2),
                Pair(-3, 2),
                Pair(-127, 7),
                Pair(-128, 8),
                Pair(-129, 8),
                Pair(-255, 8),
                Pair(-256, 9),
                Pair(-65535, 16),
                Pair(-65536, 17),
            )
        for ((value, expected) in cases) {
            val der = writeSingle(value, Asn1I32).unwrap()
            val bigint = parseSingle(der, Asn1BigInt).unwrap()
            assertEquals(expected, bigint.bitLength())
            val owned = parseSingle(der, Asn1OwnedBigInt).unwrap()
            assertEquals(expected, owned.bitLength())
        }
    }

    @Test
    public fun testBigintIsNegative() {
        assertFalse(BigInt.new(ubytes(0x01))!!.isNegative())
        assertFalse(BigInt.new(ubytes(0x00))!!.isNegative())
        assertTrue(BigInt.new(ubytes(0xff))!!.isNegative())

        assertFalse(OwnedBigInt.new(ubytes(0x01).toMutableList())!!.isNegative())
        assertFalse(OwnedBigInt.new(ubytes(0x00).toMutableList())!!.isNegative())
        assertTrue(OwnedBigInt.new(ubytes(0xff).toMutableList())!!.isNegative())
    }

    @Test
    public fun testSequenceOfClone() {
        val der = ubytes(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)
        val seq1 = parseSingle(der, Asn1SequenceOf.of(Asn1U64)).unwrap()
        assertEquals(1uL, seq1.nextOrNull())
        val seq2 = seq1.clone()
        assertEquals(listOf(2uL, 3uL), seq1.toList())
        assertEquals(listOf(2uL, 3uL), seq2.toList())
    }

    @Test
    public fun testSequenceOfLen() {
        val der = ubytes(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)
        val seq1 = parseSingle(der, Asn1SequenceOf.of(Asn1U64)).unwrap()
        val seq2 = seq1.clone()

        assertEquals(3, seq1.len())
        assertNotNull(seq1.nextOrNull())
        assertEquals(2, seq1.len())
        assertEquals(3, seq2.len())
        assertNotNull(seq1.nextOrNull())
        assertNotNull(seq1.nextOrNull())
        assertEquals(0, seq1.len())
        assertNull(seq1.nextOrNull())
        assertEquals(0, seq1.len())
        assertTrue(seq1.isEmpty())
        assertEquals(3, seq2.len())
        assertFalse(seq2.isEmpty())
    }

    @Test
    public fun testSetOfEq() {
        val s1 = SetOf.new(Parser.new(emptyList(), Depth.ROOT), Asn1Bool)
        val s2 = SetOf.new(Parser.new(emptyList(), Depth.ROOT), Asn1Bool)
        val s3 = SetOf.new(Parser.new(ubytes(0x01, 0x01, 0x00), Depth.ROOT), Asn1Bool)
        val s4 = SetOf.new(Parser.new(ubytes(0x01, 0x01, 0xff), Depth.ROOT), Asn1Bool)

        assertTrue(s1 == s2)
        assertTrue(s2 != s3)
        assertTrue(s3 == s3)
        assertTrue(s3 != s4)
    }

    @Test
    public fun testSetOfHash() {
        val s1 = SetOf.new(Parser.new(emptyList(), Depth.ROOT), Asn1Bool)
        val s2 = SetOf.new(Parser.new(emptyList(), Depth.ROOT), Asn1Bool)
        val s3 = SetOf.new(Parser.new(ubytes(0x01, 0x01, 0x00), Depth.ROOT), Asn1Bool)
        val s4 = SetOf.new(Parser.new(ubytes(0x01, 0x01, 0xff), Depth.ROOT), Asn1Bool)

        assertEquals(s1.hashCode(), s2.hashCode())
        assertNotEquals(s2.hashCode(), s3.hashCode())
        assertNotEquals(s3.hashCode(), s4.hashCode())
    }

    @Test
    public fun testSequenceOfEq() {
        val s1 = SequenceOf.new(emptyList(), Depth.ROOT, Asn1Bool).unwrap()
        val s2 = SequenceOf.new(emptyList(), Depth.ROOT, Asn1Bool).unwrap()
        val s3 = SequenceOf.new(ubytes(0x01, 0x01, 0x00), Depth.ROOT, Asn1Bool).unwrap()
        val s4 = SequenceOf.new(ubytes(0x01, 0x01, 0xff), Depth.ROOT, Asn1Bool).unwrap()

        assertTrue(s1 == s2)
        assertTrue(s2 != s3)
        assertTrue(s3 == s3)
        assertTrue(s3 != s4)
    }

    @Test
    public fun testSequenceOfHash() {
        val s1 = SequenceOf.new(emptyList(), Depth.ROOT, Asn1Bool).unwrap()
        val s2 = SequenceOf.new(emptyList(), Depth.ROOT, Asn1Bool).unwrap()
        val s3 = SequenceOf.new(ubytes(0x01, 0x01, 0x00), Depth.ROOT, Asn1Bool).unwrap()
        val s4 = SequenceOf.new(ubytes(0x01, 0x01, 0xff), Depth.ROOT, Asn1Bool).unwrap()

        assertEquals(s1.hashCode(), s2.hashCode())
        assertNotEquals(s2.hashCode(), s3.hashCode())
        assertNotEquals(s3.hashCode(), s4.hashCode())
    }

    @Test
    public fun testSequenceOfWriterClone() {
        val s1 = SequenceOfWriter.new(listOf(1, 2, 3))
        val s2 = s1.copy()
        assertEquals(s1, s2)
    }

    @Test
    public fun testSetOfWriterClone() {
        val s1 = SetOfWriter.new(listOf(1, 2, 3))
        val s2 = s1.copy()
        assertEquals(s1, s2)
    }

    @Test
    public fun testDatetimeNew() {
        assertTrue(DateTime.new(2038u, 13u, 1u, 12u, 0u, 0u).isErr())
        assertTrue(DateTime.new(2000u, 1u, 1u, 12u, 60u, 0u).isErr())
        assertTrue(DateTime.new(2000u, 1u, 1u, 12u, 0u, 60u).isErr())
        assertTrue(DateTime.new(2000u, 1u, 1u, 24u, 0u, 0u).isErr())
    }

    @Test
    public fun testDatetimePartialord() {
        val point = DateTime.new(2023u, 6u, 15u, 14u, 26u, 5u).unwrap()
        assertTrue(point < DateTime.new(2023u, 6u, 15u, 14u, 26u, 6u).unwrap())
        assertTrue(point < DateTime.new(2023u, 6u, 15u, 14u, 27u, 5u).unwrap())
        assertTrue(point < DateTime.new(2023u, 6u, 15u, 15u, 26u, 5u).unwrap())
        assertTrue(point < DateTime.new(2023u, 6u, 16u, 14u, 26u, 5u).unwrap())
        assertTrue(point < DateTime.new(2023u, 7u, 15u, 14u, 26u, 5u).unwrap())
        assertTrue(point < DateTime.new(2024u, 6u, 15u, 14u, 26u, 5u).unwrap())

        assertTrue(point > DateTime.new(2023u, 6u, 15u, 14u, 26u, 4u).unwrap())
        assertTrue(point > DateTime.new(2023u, 6u, 15u, 14u, 25u, 5u).unwrap())
        assertTrue(point > DateTime.new(2023u, 6u, 15u, 13u, 26u, 5u).unwrap())
        assertTrue(point > DateTime.new(2023u, 6u, 14u, 14u, 26u, 5u).unwrap())
        assertTrue(point > DateTime.new(2023u, 5u, 15u, 14u, 26u, 5u).unwrap())
        assertTrue(point > DateTime.new(2022u, 6u, 15u, 14u, 26u, 5u).unwrap())
    }

    @Test
    public fun testUtctimeNew() {
        assertTrue(UtcTime.new(DateTime.new(1950u, 1u, 1u, 12u, 0u, 0u).unwrap()).isOk())
        assertTrue(UtcTime.new(DateTime.new(1949u, 1u, 1u, 12u, 0u, 0u).unwrap()).isErr())
        assertTrue(UtcTime.new(DateTime.new(2050u, 1u, 1u, 12u, 0u, 0u).unwrap()).isErr())
        assertTrue(UtcTime.new(DateTime.new(2100u, 1u, 1u, 12u, 0u, 0u).unwrap()).isErr())
    }

    @Test
    public fun testX509GeneralizedtimeNew() {
        assertTrue(X509GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap()).isOk())
    }

    @Test
    public fun testGeneralizedTimeNew() {
        assertTrue(GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), 1234u).isOk())
        assertTrue(GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), null).isOk())
        assertTrue(GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), 999_999_999u).isOk())
        assertTrue(GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), 1_000_000_000u).isErr())
        assertTrue(GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), 1_000_000_001u).isErr())
    }

    @Test
    public fun testGeneralizedTimePartialOrd() {
        val point = GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), 1234u).unwrap()
        assertTrue(point < GeneralizedTime.new(DateTime.new(2023u, 6u, 30u, 23u, 59u, 59u).unwrap(), 1234u).unwrap())
        assertTrue(point < GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), 1235u).unwrap())
        assertTrue(point > GeneralizedTime.new(DateTime.new(2015u, 6u, 30u, 23u, 59u, 59u).unwrap(), null).unwrap())
    }

    @Test
    public fun testEnumeratedValue() {
        assertEquals(4u, Enumerated.new(4u).value())
    }

    @Test
    public fun testImplicitAsInner() {
        assertEquals(12, Implicit.new(12).asInner())
    }

    @Test
    public fun testExplicitAsInner() {
        assertEquals(12, Explicit.new(12).asInner())
    }

    @Test
    public fun testConst() {
        val marker = DefinedByMarker.marker<ObjectIdentifier>()
        assertEquals(DefinedByMarker.marker<ObjectIdentifier>(), marker)
    }

    @Test
    public fun testDefinedByMarkerParse() {
        val codec = Asn1DefinedByMarker<ObjectIdentifier>()
        assertFails {
            io.github.kotlinmania.asn1.parser
                .parse(emptyList()) { p -> p.readElement(codec) }
        }
    }

    @Test
    public fun testDefinedByMarkerCanParse() {
        val codec = Asn1DefinedByMarker<ObjectIdentifier>()
        assertFails {
            codec.canParse(Tag.primitive(2u))
        }
    }

    @Test
    public fun testDefinedByMarkerWrite() {
        val codec = Asn1DefinedByMarker<ObjectIdentifier>()
        assertFails {
            write { w -> w.writeElement(DefinedByMarker.marker(), codec) }
        }
    }

    @Test
    public fun testDefinedByMarkerEncodedLength() {
        val codec = Asn1DefinedByMarker<ObjectIdentifier>()
        assertFails {
            codec.encodedLength(DefinedByMarker.marker())
        }
    }
}
