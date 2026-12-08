// port-lint: tests writer.rs
package io.github.kotlinmania.asn1.writer

import io.github.kotlinmania.asn1.asciiBytes
import io.github.kotlinmania.asn1.bitstring.BitString
import io.github.kotlinmania.asn1.bitstring.OwnedBitString
import io.github.kotlinmania.asn1.concatBytes
import io.github.kotlinmania.asn1.objectidentifier.ObjectIdentifier
import io.github.kotlinmania.asn1.parser.parseSingle
import io.github.kotlinmania.asn1.tag.Tag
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
import io.github.kotlinmania.asn1.types.Asn1Sequence
import io.github.kotlinmania.asn1.types.Asn1SequenceOf
import io.github.kotlinmania.asn1.types.Asn1SequenceOfWriter
import io.github.kotlinmania.asn1.types.Asn1SequenceWriter
import io.github.kotlinmania.asn1.types.Asn1Set
import io.github.kotlinmania.asn1.types.Asn1SetOf
import io.github.kotlinmania.asn1.types.Asn1SetOfWriter
import io.github.kotlinmania.asn1.types.Asn1SetWriter
import io.github.kotlinmania.asn1.types.Asn1Tlv
import io.github.kotlinmania.asn1.types.Asn1U16
import io.github.kotlinmania.asn1.types.Asn1U64
import io.github.kotlinmania.asn1.types.Asn1U8
import io.github.kotlinmania.asn1.types.Asn1Writable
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
import io.github.kotlinmania.asn1.types.SequenceOfWriter
import io.github.kotlinmania.asn1.types.SequenceWriter
import io.github.kotlinmania.asn1.types.SetElementWriter
import io.github.kotlinmania.asn1.types.SetOfWriter
import io.github.kotlinmania.asn1.types.SetWriter
import io.github.kotlinmania.asn1.types.SimpleAsn1Writable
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

public class WriterInlineTests {
    private fun <T> assertWrites(
        codec: Asn1Writable<T>,
        data: List<Pair<T, List<UByte>>>,
    ) {
        for ((value, expected) in data) {
            val result = writeSingle(value, codec).unwrap()
            assertEquals(expected, result)
        }
    }

    @Test
    public fun testInsertAtPosition() {
        val v = WriteBuf.new(ubytes(1, 2, 3, 4).toMutableList())
        insertAtPosition(v, 2, ubytes(5, 6)).unwrap()
        assertEquals(ubytes(1, 2, 5, 6, 3, 4), v.asSlice())
    }

    @Test
    public fun testWriteErrorEq() {
        assertEquals(WriteError.AllocationError, WriteError.AllocationError)
    }

    @Test
    public fun testWriteElement() {
        assertEquals(ubytes(0x05, 0x00), write { w -> w.writeElement(Unit, Asn1Null) }.unwrap())
    }

    @Test
    public fun testWriteNull() {
        assertWrites(Asn1Null, listOf(Pair(Unit, ubytes(0x05, 0x00))))
    }

    @Test
    public fun testWriteBool() {
        assertWrites(
            Asn1Bool,
            listOf(
                Pair(false, ubytes(0x01, 0x01, 0x00)),
                Pair(true, ubytes(0x01, 0x01, 0xff)),
            ),
        )
    }

    @Test
    public fun testWriteOctetString() {
        val a129 = List(129) { 'a'.code.toUByte() }
        val a258 = List(258) { 'a'.code.toUByte() }
        assertWrites(
            Asn1Bytes,
            listOf(
                Pair(emptyList(), ubytes(0x04, 0x00)),
                Pair(ubytes(0x01, 0x02, 0x03), ubytes(0x04, 0x03, 0x01, 0x02, 0x03)),
                Pair(a129, concatBytes(ubytes(0x04, 0x81, 0x81), a129)),
                Pair(a258, concatBytes(ubytes(0x04, 0x82, 0x01, 0x02), a258)),
            ),
        )
        assertWrites(Asn1FixedBytes(0), listOf(Pair(emptyList(), ubytes(0x04, 0x00))))
        assertWrites(Asn1FixedBytes(1), listOf(Pair(ubytes(1), ubytes(0x04, 0x01, 0x01))))
        assertWrites(Asn1FixedBytes(2), listOf(Pair(ubytes(2, 3), ubytes(0x04, 0x02, 0x02, 0x03))))
    }

    @Test
    public fun testWriteOctetStringEncoded() {
        assertWrites(
            Asn1OctetStringEncoded(Asn1Bool),
            listOf(
                Pair(OctetStringEncoded.new(true), ubytes(0x04, 0x03, 0x01, 0x01, 0xff)),
                Pair(OctetStringEncoded.new(false), ubytes(0x04, 0x03, 0x01, 0x01, 0x00)),
            ),
        )
    }

    @Test
    public fun testWritePrintableString() {
        val x128 = "x".repeat(128)
        assertWrites(
            PrintableString,
            listOf(
                Pair(PrintableString.new("Test User 1")!!, concatBytes(ubytes(0x13, 0x0b), asciiBytes("Test User 1"))),
                Pair(PrintableString.new(x128)!!, concatBytes(ubytes(0x13, 0x81, 0x80), asciiBytes(x128))),
            ),
        )
    }

    @Test
    public fun testWriteNumericString() {
        assertWrites(
            NumericString,
            listOf(Pair(NumericString.new("12 34")!!, concatBytes(ubytes(0x12, 0x05), asciiBytes("12 34")))),
        )
    }

    @Test
    public fun testWriteIa5string() {
        val x128 = "x".repeat(128)
        assertWrites(
            IA5String,
            listOf(
                Pair(IA5String.new("Test User 1")!!, concatBytes(ubytes(0x16, 0x0b), asciiBytes("Test User 1"))),
                Pair(IA5String.new(x128)!!, concatBytes(ubytes(0x16, 0x81, 0x80), asciiBytes(x128))),
            ),
        )
    }

    @Test
    public fun testWriteUtf8string() {
        val x128 = "x".repeat(128)
        assertWrites(
            Utf8String,
            listOf(
                Pair(Utf8String.new("Test User 1"), concatBytes(ubytes(0x0c, 0x0b), asciiBytes("Test User 1"))),
                Pair(Utf8String.new(x128), concatBytes(ubytes(0x0c, 0x81, 0x80), asciiBytes(x128))),
            ),
        )
    }

    @Test
    public fun testWriteVisiblestring() {
        val x128 = "x".repeat(128)
        assertWrites(
            VisibleString,
            listOf(
                Pair(VisibleString.new("Test User 1")!!, concatBytes(ubytes(0x1a, 0x0b), asciiBytes("Test User 1"))),
                Pair(VisibleString.new(x128)!!, concatBytes(ubytes(0x1a, 0x81, 0x80), asciiBytes(x128))),
            ),
        )
    }

    @Test
    public fun testWriteBmpstring() {
        val abc = ubytes(0x00, 'a'.code, 0x00, 'b'.code, 0x00, 'c'.code)
        assertWrites(BMPString, listOf(Pair(BMPString.new(abc)!!, concatBytes(ubytes(0x1e, 0x06), abc))))
    }

    @Test
    public fun testWriteUniversalstring() {
        val abc = ubytes(0x00, 0x00, 0x00, 'a'.code, 0x00, 0x00, 0x00, 'b'.code, 0x00, 0x00, 0x00, 'c'.code)
        assertWrites(UniversalString, listOf(Pair(UniversalString.new(abc)!!, concatBytes(ubytes(0x1c, 0x0c), abc))))
    }

    @Test
    public fun testWriteI64() {
        assertWrites(
            Asn1I64,
            listOf(
                Pair(0L, ubytes(0x02, 0x01, 0x00)),
                Pair(127L, ubytes(0x02, 0x01, 0x7f)),
                Pair(128L, ubytes(0x02, 0x02, 0x00, 0x80)),
                Pair(255L, ubytes(0x02, 0x02, 0x00, 0xff)),
                Pair(256L, ubytes(0x02, 0x02, 0x01, 0x00)),
                Pair(-1L, ubytes(0x02, 0x01, 0xff)),
                Pair(-128L, ubytes(0x02, 0x01, 0x80)),
                Pair(-129L, ubytes(0x02, 0x02, 0xff, 0x7f)),
            ),
        )
    }

    @Test
    public fun testWriteU64() {
        assertWrites(
            Asn1U64,
            listOf(
                Pair(12356915591483590945uL, ubytes(0x02, 0x09, 0x00, 0xab, 0x7c, 0x95, 0x42, 0xbd, 0xdd, 0x89, 0x21)),
            ),
        )
    }

    @Test
    public fun testWriteI32() {
        assertWrites(
            Asn1I32,
            listOf(
                Pair(0, ubytes(0x02, 0x01, 0x00)),
                Pair(127, ubytes(0x02, 0x01, 0x7f)),
                Pair(128, ubytes(0x02, 0x02, 0x00, 0x80)),
                Pair(255, ubytes(0x02, 0x02, 0x00, 0xff)),
                Pair(256, ubytes(0x02, 0x02, 0x01, 0x00)),
                Pair(-1, ubytes(0x02, 0x01, 0xff)),
                Pair(-128, ubytes(0x02, 0x01, 0x80)),
                Pair(-129, ubytes(0x02, 0x02, 0xff, 0x7f)),
            ),
        )
    }

    @Test
    public fun testWriteU16() {
        assertWrites(
            Asn1U16,
            listOf(
                Pair(0u.toUShort(), ubytes(0x02, 0x01, 0x00)),
                Pair(1u.toUShort(), ubytes(0x02, 0x01, 0x01)),
                Pair(256u.toUShort(), ubytes(0x02, 0x02, 0x01, 0x00)),
                Pair(65535u.toUShort(), ubytes(0x02, 0x03, 0x00, 0xff, 0xff)),
            ),
        )
    }

    @Test
    public fun testWriteI16() {
        assertWrites(
            Asn1I16,
            listOf(
                Pair(0.toShort(), ubytes(0x02, 0x01, 0x00)),
                Pair(1.toShort(), ubytes(0x02, 0x01, 0x01)),
                Pair((-256).toShort(), ubytes(0x02, 0x02, 0xff, 0x00)),
                Pair((-1).toShort(), ubytes(0x02, 0x01, 0xff)),
                Pair((-32768).toShort(), ubytes(0x02, 0x02, 0x80, 0x00)),
                Pair(32767.toShort(), ubytes(0x02, 0x02, 0x7f, 0xff)),
            ),
        )
    }

    // Kotlin has no distinct NonZeroI*/NonZeroU* wrapper types in stdlib;
    // primitive integer codecs already cover boundary values (1, -1, MIN_VALUE, MAX_VALUE).

    @Test
    public fun testWriteU8() {
        assertWrites(
            Asn1U8,
            listOf(
                Pair(0u.toUByte(), ubytes(0x02, 0x01, 0x00)),
                Pair(127u.toUByte(), ubytes(0x02, 0x01, 0x7f)),
                Pair(128u.toUByte(), ubytes(0x02, 0x02, 0x00, 0x80)),
            ),
        )
    }

    @Test
    public fun testWriteI8() {
        assertWrites(
            Asn1I8,
            listOf(
                Pair(0.toByte(), ubytes(0x02, 0x01, 0x00)),
                Pair(127.toByte(), ubytes(0x02, 0x01, 0x7f)),
                Pair((-1).toByte(), ubytes(0x02, 0x01, 0xff)),
                Pair((-128).toByte(), ubytes(0x02, 0x01, 0x80)),
            ),
        )
    }

    @Test
    public fun testWriteBiguint() {
        assertWrites(
            Asn1BigUint,
            listOf(
                Pair(BigUint.new(ubytes(0x00, 0xff))!!, ubytes(0x02, 0x02, 0x00, 0xff)),
                Pair(
                    BigUint.new(ubytes(0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))!!,
                    ubytes(0x02, 0x0d, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
            ),
        )
    }

    @Test
    public fun testWriteOwnedbiguint() {
        assertWrites(
            OwnedBigUint,
            listOf(
                Pair(OwnedBigUint.new(ubytes(0x00, 0xff).toMutableList())!!, ubytes(0x02, 0x02, 0x00, 0xff)),
                Pair(
                    OwnedBigUint.new(ubytes(0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff).toMutableList())!!,
                    ubytes(0x02, 0x0d, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
            ),
        )
    }

    @Test
    public fun testWriteBigint() {
        assertWrites(
            Asn1BigInt,
            listOf(
                Pair(BigInt.new(ubytes(0xff))!!, ubytes(0x02, 0x01, 0xff)),
                Pair(
                    BigInt.new(ubytes(0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff))!!,
                    ubytes(0x02, 0x0c, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
            ),
        )
    }

    @Test
    public fun testWriteOwnedbigint() {
        assertWrites(
            OwnedBigInt,
            listOf(
                Pair(OwnedBigInt.new(ubytes(0xff).toMutableList())!!, ubytes(0x02, 0x01, 0xff)),
                Pair(
                    OwnedBigInt.new(ubytes(0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff).toMutableList())!!,
                    ubytes(0x02, 0x0c, 0xff, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff),
                ),
            ),
        )
    }

    @Test
    public fun testWriteObjectIdentifier() {
        assertWrites(
            Asn1Oid,
            listOf(
                Pair(ObjectIdentifier.fromString("1.2.840.113549")!!, ubytes(0x06, 0x06, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d)),
                Pair(ObjectIdentifier.fromString("1.2.3.4")!!, ubytes(0x06, 0x03, 0x2a, 0x03, 0x04)),
                Pair(ObjectIdentifier.fromString("1.2.840.133549.1.1.5")!!, ubytes(0x06, 0x09, 0x2a, 0x86, 0x48, 0x88, 0x93, 0x2d, 0x01, 0x01, 0x05)),
                Pair(ObjectIdentifier.fromString("2.100.3")!!, ubytes(0x06, 0x03, 0x81, 0x34, 0x03)),
                Pair(ObjectIdentifier.fromString("2.4.0")!!, ubytes(0x06, 0x02, 0x54, 0x00)),
            ),
        )
    }

    @Test
    public fun testWriteBitString() {
        assertWrites(
            Asn1BitString,
            listOf(
                Pair(BitString.new(emptyList(), 0u)!!, ubytes(0x03, 0x01, 0x00)),
                Pair(BitString.new(ubytes(0x80), 7u)!!, ubytes(0x03, 0x02, 0x07, 0x80)),
                Pair(BitString.new(ubytes(0x81, 0xf0), 4u)!!, ubytes(0x03, 0x03, 0x04, 0x81, 0xf0)),
            ),
        )
        assertWrites(
            Asn1OwnedBitString,
            listOf(
                Pair(OwnedBitString.new(emptyList(), 0u)!!, ubytes(0x03, 0x01, 0x00)),
                Pair(OwnedBitString.new(ubytes(0x80), 7u)!!, ubytes(0x03, 0x02, 0x07, 0x80)),
                Pair(OwnedBitString.new(ubytes(0x81, 0xf0), 4u)!!, ubytes(0x03, 0x03, 0x04, 0x81, 0xf0)),
            ),
        )
    }

    @Test
    public fun testWriteUtctime() {
        assertWrites(
            UtcTime,
            listOf(
                Pair(UtcTime.new(DateTime.new(1991u, 5u, 6u, 23u, 45u, 40u).unwrap()).unwrap(), concatBytes(ubytes(0x17, 0x0d), asciiBytes("910506234540Z"))),
                Pair(UtcTime.new(DateTime.new(1970u, 1u, 1u, 0u, 0u, 0u).unwrap()).unwrap(), concatBytes(ubytes(0x17, 0x0d), asciiBytes("700101000000Z"))),
                Pair(UtcTime.new(DateTime.new(2009u, 11u, 15u, 22u, 56u, 16u).unwrap()).unwrap(), concatBytes(ubytes(0x17, 0x0d), asciiBytes("091115225616Z"))),
            ),
        )
    }

    @Test
    public fun testWriteX509Generalizedtime() {
        assertWrites(
            X509GeneralizedTime,
            listOf(
                Pair(X509GeneralizedTime.new(DateTime.new(1991u, 5u, 6u, 23u, 45u, 40u).unwrap()).unwrap(), concatBytes(ubytes(0x18, 0x0f), asciiBytes("19910506234540Z"))),
                Pair(X509GeneralizedTime.new(DateTime.new(1970u, 1u, 1u, 0u, 0u, 0u).unwrap()).unwrap(), concatBytes(ubytes(0x18, 0x0f), asciiBytes("19700101000000Z"))),
                Pair(X509GeneralizedTime.new(DateTime.new(2009u, 11u, 15u, 22u, 56u, 16u).unwrap()).unwrap(), concatBytes(ubytes(0x18, 0x0f), asciiBytes("20091115225616Z"))),
            ),
        )
    }

    @Test
    public fun testWriteGeneralizedtime() {
        assertWrites(
            GeneralizedTime,
            listOf(
                Pair(GeneralizedTime.new(DateTime.new(1991u, 5u, 6u, 23u, 45u, 40u).unwrap(), 1_234u).unwrap(), concatBytes(ubytes(0x18, 0x19), asciiBytes("19910506234540.000001234Z"))),
                Pair(GeneralizedTime.new(DateTime.new(1991u, 5u, 6u, 23u, 45u, 40u).unwrap(), 1u).unwrap(), concatBytes(ubytes(0x18, 0x19), asciiBytes("19910506234540.000000001Z"))),
                Pair(GeneralizedTime.new(DateTime.new(1970u, 1u, 1u, 0u, 0u, 0u).unwrap(), null).unwrap(), concatBytes(ubytes(0x18, 0x0f), asciiBytes("19700101000000Z"))),
                Pair(GeneralizedTime.new(DateTime.new(2009u, 11u, 15u, 22u, 56u, 16u).unwrap(), 100_000_000u).unwrap(), concatBytes(ubytes(0x18, 0x11), asciiBytes("20091115225616.1Z"))),
                Pair(GeneralizedTime.new(DateTime.new(2009u, 11u, 15u, 22u, 56u, 16u).unwrap(), 999_999_999u).unwrap(), concatBytes(ubytes(0x18, 0x19), asciiBytes("20091115225616.999999999Z"))),
            ),
        )
    }

    @Test
    public fun testWriteEnumerated() {
        assertWrites(
            Enumerated,
            listOf(
                Pair(Enumerated.new(0u), ubytes(0x0a, 0x01, 0x00)),
                Pair(Enumerated.new(12u), ubytes(0x0a, 0x01, 0x0c)),
            ),
        )
    }

    @Test
    public fun testWriteSequence() {
        assertEquals(
            ubytes(0x30, 0x02, 0x05, 0x00),
            write { w -> w.writeElement(SequenceWriter.new { w1 -> w1.writeElement(Unit, Asn1Null) }, Asn1SequenceWriter) }.unwrap(),
        )
        assertEquals(
            ubytes(0x30, 0x03, 0x01, 0x01, 0xff),
            write { w -> w.writeElement(SequenceWriter.new { w1 -> w1.writeElement(true, Asn1Bool) }, Asn1SequenceWriter) }.unwrap(),
        )
        val a129 = List(129) { 'a'.code.toUByte() }
        assertEquals(
            concatBytes(ubytes(0x30, 0x81, 0x84, 0x04, 0x81, 0x81), a129),
            write { w -> w.writeElement(SequenceWriter.new { w1 -> w1.writeElement(a129, Asn1Bytes) }, Asn1SequenceWriter) }.unwrap(),
        )

        val seqBytes = ubytes(0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x06)
        assertWrites(Asn1Sequence, listOf(Pair(parseSingle(seqBytes, Asn1Sequence).unwrap(), seqBytes)))
    }

    @Test
    public fun testWriteSequenceOf() {
        assertWrites(
            Asn1SequenceOfWriter(Asn1U8),
            listOf(
                Pair(SequenceOfWriter.new(emptyList()), ubytes(0x30, 0x00)),
                Pair(SequenceOfWriter.new(ubytes(1, 2, 3)), ubytes(0x30, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
            ),
        )
        assertWrites(
            Asn1SequenceOfWriter(Asn1SequenceWriter),
            listOf(
                Pair(SequenceOfWriter.new(emptyList()), ubytes(0x30, 0x00)),
                Pair(SequenceOfWriter.new(listOf(SequenceWriter.new { Result.Ok(Unit) })), ubytes(0x30, 0x02, 0x30, 0x00)),
                Pair(
                    SequenceOfWriter.new(listOf(SequenceWriter.new { w -> w.writeElement(1uL, Asn1U64) })),
                    ubytes(0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01),
                ),
            ),
        )

        val seqOfBytes = ubytes(0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07)
        val seqOfCodec = Asn1SequenceOf.of(Asn1U64)
        assertWrites(seqOfCodec, listOf(Pair(parseSingle(seqOfBytes, seqOfCodec).unwrap(), seqOfBytes)))
    }

    @Test
    public fun testWriteSet() {
        assertEquals(
            ubytes(0x31, 0x02, 0x05, 0x00),
            write { w -> w.writeElement(SetWriter.new { w1 -> w1.writeElement(Unit, Asn1Null) }, Asn1SetWriter) }.unwrap(),
        )
        assertEquals(
            ubytes(0x31, 0x03, 0x01, 0x01, 0xff),
            write { w -> w.writeElement(SetWriter.new { w1 -> w1.writeElement(true, Asn1Bool) }, Asn1SetWriter) }.unwrap(),
        )
        val a129 = List(129) { 'a'.code.toUByte() }
        assertEquals(
            concatBytes(ubytes(0x31, 0x81, 0x84, 0x04, 0x81, 0x81), a129),
            write { w -> w.writeElement(SetWriter.new { w1 -> w1.writeElement(a129, Asn1Bytes) }, Asn1SetWriter) }.unwrap(),
        )

        val setBytes = ubytes(0x31, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x06)
        assertWrites(Asn1Set, listOf(Pair(parseSingle(setBytes, Asn1Set).unwrap(), setBytes)))

        assertTrue(
            write { w ->
                w.writeElement(
                    SetWriter.new { w1 ->
                        w1.writeElement(true, Asn1Bool).unwrap()
                        w1.writeElement(1L, Asn1I64)
                    },
                    Asn1SetWriter,
                )
            }.isOk(),
        )

        assertEquals(
            Result.Err<List<UByte>, WriteError>(WriteError.InvalidSetOrdering),
            write { w ->
                w.writeElement(
                    SetWriter.new { w1 ->
                        w1.writeElement(1L, Asn1I64).unwrap()
                        w1.writeElement(true, Asn1Bool)
                    },
                    Asn1SetWriter,
                )
            },
        )

        val optI64 = Asn1Optional.of(Asn1I64)
        assertEquals(
            ubytes(0x31, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x01),
            write { w ->
                w.writeElement(
                    SetWriter.new { w1 ->
                        w1.writeElement(true, Asn1Bool).unwrap()
                        w1.writeElement(1L, optI64)
                    },
                    Asn1SetWriter,
                )
            }.unwrap(),
        )

        assertEquals(
            ubytes(0x31, 0x03, 0x01, 0x01, 0xff),
            write { w ->
                w.writeElement(
                    SetWriter.new { w1 ->
                        w1.writeElement(true, Asn1Bool).unwrap()
                        w1.writeElement(null, optI64)
                    },
                    Asn1SetWriter,
                )
            }.unwrap(),
        )
    }

    @Test
    public fun testWriteSetOf() {
        assertWrites(
            Asn1SetOfWriter(Asn1U8),
            listOf(
                Pair(SetOfWriter.new(emptyList()), ubytes(0x31, 0x00)),
                Pair(SetOfWriter.new(ubytes(1)), ubytes(0x31, 0x03, 0x02, 0x01, 0x01)),
                Pair(SetOfWriter.new(ubytes(1, 2, 3)), ubytes(0x31, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
                Pair(SetOfWriter.new(ubytes(3, 2, 1)), ubytes(0x31, 0x09, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03)),
            ),
        )

        val setOfBytes = ubytes(0x31, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07)
        val setOfCodec = Asn1SetOf.of(Asn1U64)
        assertWrites(setOfCodec, listOf(Pair(parseSingle(setOfBytes, setOfCodec).unwrap(), setOfBytes)))
    }

    @Test
    public fun testWriteImplicit() {
        assertWrites(
            Asn1Implicit.of(2u, Asn1Bool),
            listOf(
                Pair(Implicit.new(true), ubytes(0x82, 0x01, 0xff)),
                Pair(Implicit.new(false), ubytes(0x82, 0x01, 0x00)),
            ),
        )

        assertEquals(
            ubytes(0x82, 0x01, 0xff),
            write { w -> w.writeImplicitElement(true, 2u, Asn1Bool) }.unwrap(),
        )

        assertEquals(
            ubytes(0xa2, 0x00),
            write { w -> w.writeImplicitElement(SequenceWriter.new { Result.Ok(Unit) }, 2u, Asn1SequenceWriter) }.unwrap(),
        )
    }

    @Test
    public fun testWriteExplicit() {
        assertWrites(
            Asn1Explicit.of(2u, Asn1Bool),
            listOf(
                Pair(Explicit.new(true), ubytes(0xa2, 0x03, 0x01, 0x01, 0xff)),
                Pair(Explicit.new(false), ubytes(0xa2, 0x03, 0x01, 0x01, 0x00)),
            ),
        )

        assertEquals(
            ubytes(0xa2, 0x03, 0x01, 0x01, 0xff),
            write { w -> w.writeExplicitElement(true, 2u, Asn1Bool) }.unwrap(),
        )
    }

    @Test
    public fun testWriteOption() {
        assertWrites(
            Asn1Optional.of(Asn1Bool),
            listOf(
                Pair(true, ubytes(0x01, 0x01, 0xff)),
                Pair(false, ubytes(0x01, 0x01, 0x00)),
                Pair(null, emptyList()),
            ),
        )
    }

    @Test
    public fun testWriteChoice() {
        assertWrites(
            Asn1Choice1.of(Asn1Bool),
            listOf(Pair(Choice1.ChoiceA(true), ubytes(0x01, 0x01, 0xff))),
        )
        assertWrites(
            Asn1Choice2.of(Asn1Bool, Asn1I64),
            listOf(
                Pair(Choice2.ChoiceA(true), ubytes(0x01, 0x01, 0xff)),
                Pair(Choice2.ChoiceB(18L), ubytes(0x02, 0x01, 0x12)),
            ),
        )
        assertWrites(
            Asn1Choice3.of(Asn1Bool, Asn1I64, Asn1Null),
            listOf(
                Pair(Choice3.ChoiceA(true), ubytes(0x01, 0x01, 0xff)),
                Pair(Choice3.ChoiceB(18L), ubytes(0x02, 0x01, 0x12)),
                Pair(Choice3.ChoiceC(Unit), ubytes(0x05, 0x00)),
            ),
        )
    }

    @Test
    public fun testWriteTlv() {
        val cases =
            listOf(
                ubytes(0x01, 0x01, 0x00),
                ubytes(0x1f, 0x81, 0x80, 0x01, 0x00),
                ubytes(0x1f, 0x1f, 0x00),
            )
        assertWrites(Asn1Tlv, cases.map { Pair(parseSingle(it, Asn1Tlv).unwrap(), it) })
    }

    @Test
    public fun testWriteBox() {
        assertWrites(Asn1U8, listOf(Pair(12u.toUByte(), ubytes(0x02, 0x01, 0x0c))))
        assertWrites(Asn1I32, listOf(Pair(0, ubytes(0x02, 0x01, 0x00))))
    }

    @Test
    public fun testWriteErrorDisplay() {
        assertEquals("allocation error", WriteError.AllocationError.toString())
        assertEquals("SET elements are not in DER order", WriteError.InvalidSetOrdering.toString())
    }

    @Test
    public fun testCustomWriteError() {
        val result: Result<List<UByte>, CustomWriteError> =
            writeWithError { w ->
                w.writeTlvWithError(Tag.primitive(0x04u), 0, { e -> CustomWriteError.Write(e) }) { _ ->
                    Result.Err(CustomWriteError.Custom)
                }
            }
        assertEquals(Result.Err<List<UByte>, CustomWriteError>(CustomWriteError.Custom), result)
        assertEquals(
            CustomWriteError.Write(WriteError.AllocationError),
            CustomWriteError.from(WriteError.AllocationError),
        )
    }

    private sealed class CustomWriteError {
        data class Write(
            val value: WriteError,
        ) : CustomWriteError()

        data object Custom : CustomWriteError()

        companion object {
            fun from(e: WriteError): CustomWriteError = Write(e)
        }
    }
}
