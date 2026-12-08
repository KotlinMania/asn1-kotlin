// port-lint: tests tests/roundtrip_tests.rs
package io.github.kotlinmania.asn1

import io.github.kotlinmania.asn1.bitstring.OwnedBitString
import io.github.kotlinmania.asn1.objectidentifier.oid
import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.parser.parse
import io.github.kotlinmania.asn1.parser.parseSingle
import io.github.kotlinmania.asn1.types.Asn1Bool
import io.github.kotlinmania.asn1.types.Asn1Choice2
import io.github.kotlinmania.asn1.types.Asn1Explicit
import io.github.kotlinmania.asn1.types.Asn1I64
import io.github.kotlinmania.asn1.types.Asn1Implicit
import io.github.kotlinmania.asn1.types.Asn1Null
import io.github.kotlinmania.asn1.types.Asn1OctetStringEncoded
import io.github.kotlinmania.asn1.types.Asn1Oid
import io.github.kotlinmania.asn1.types.Asn1Optional
import io.github.kotlinmania.asn1.types.Asn1OwnedBitString
import io.github.kotlinmania.asn1.types.Asn1Readable
import io.github.kotlinmania.asn1.types.Asn1Sequence
import io.github.kotlinmania.asn1.types.Asn1SequenceOf
import io.github.kotlinmania.asn1.types.Asn1SequenceOfWriter
import io.github.kotlinmania.asn1.types.Asn1SequenceWriter
import io.github.kotlinmania.asn1.types.Asn1SetOf
import io.github.kotlinmania.asn1.types.Asn1SetOfWriter
import io.github.kotlinmania.asn1.types.Asn1U32
import io.github.kotlinmania.asn1.types.Asn1U64
import io.github.kotlinmania.asn1.types.Asn1Writable
import io.github.kotlinmania.asn1.types.Choice2
import io.github.kotlinmania.asn1.types.DateTime
import io.github.kotlinmania.asn1.types.Explicit
import io.github.kotlinmania.asn1.types.GeneralizedTime
import io.github.kotlinmania.asn1.types.Implicit
import io.github.kotlinmania.asn1.types.OctetStringEncoded
import io.github.kotlinmania.asn1.types.PrintableString
import io.github.kotlinmania.asn1.types.SequenceOfWriter
import io.github.kotlinmania.asn1.types.SequenceWriter
import io.github.kotlinmania.asn1.types.SetOfWriter
import io.github.kotlinmania.asn1.types.UtcTime
import io.github.kotlinmania.asn1.writer.write
import io.github.kotlinmania.asn1.writer.writeSingle
import io.github.kotlinmania.rustlang.core.result.Result
import kotlin.test.Test
import kotlin.test.assertEquals

public class RoundtripTests {
    private fun <T, C> assertRoundtrip(
        codec: C,
        value: T,
    ) where C : Asn1Readable<T>, C : Asn1Writable<T> {
        val der = writeSingle(value, codec).unwrap()
        val decoded = parseSingle(der, codec).unwrap()
        assertEquals(value, decoded)
    }

    @Test
    public fun testPrimitiveAndWrapperRoundtrips() {
        assertRoundtrip(Asn1Null, Unit)
        assertRoundtrip(Asn1Bool, true)
        assertRoundtrip(Asn1Bool, false)
        assertRoundtrip(Asn1I64, -123_456_789L)
        assertRoundtrip(Asn1U64, 123_456_789uL)
        assertRoundtrip(Asn1U32, 42u)
        assertRoundtrip(Asn1Oid, oid(1, 2, 840, 113549, 1, 1, 11))
        assertRoundtrip(PrintableString, PrintableString.new("KotlinMania ASN.1")!!)
        assertRoundtrip(Asn1OwnedBitString, OwnedBitString.new(ubytes(0x81, 0xf0), 4u)!!)
        assertRoundtrip(Asn1OctetStringEncoded(Asn1I64), OctetStringEncoded.new(999L))
        assertRoundtrip(Asn1Implicit.of(0u, Asn1Bool), Implicit.new(true))
        assertRoundtrip(Asn1Explicit.of(1u, Asn1U32), Explicit.new(100u))
        assertRoundtrip(Asn1Choice2.of(Asn1Bool, Asn1I64), Choice2.ChoiceB(77L))
        assertRoundtrip(UtcTime, UtcTime.new(DateTime.new(2024u, 2u, 29u, 12u, 30u, 0u).unwrap()).unwrap())
        assertRoundtrip(
            GeneralizedTime,
            GeneralizedTime.new(DateTime.new(2035u, 11u, 15u, 8u, 9u, 10u).unwrap(), 123_000_000u).unwrap(),
        )
    }

    @Test
    public fun testSequenceAndOptionalDefaultRoundtrip() {
        val encodedDefault =
            write { w ->
                w.writeElement(
                    SequenceWriter.new { seqW ->
                        seqW.writeElement(toOptionalDefault(false, false), Asn1Optional.of(Asn1Bool)).unwrap()
                        seqW.writeElement(toOptionalDefault(5u, 0u), Asn1Optional.of(Asn1U32))
                    },
                    Asn1SequenceWriter,
                )
            }.unwrap()

        val decoded =
            parse(encodedDefault) { p ->
                val seq = (p.readElement(Asn1Sequence) as Result.Ok).okValue()
                seq.parse { sp ->
                    val flag =
                        fromOptionalDefault(
                            (sp.readElement(Asn1Optional.of(Asn1Bool)) as Result.Ok).okValue(),
                            false,
                        ).unwrap()
                    val version =
                        fromOptionalDefault(
                            (sp.readElement(Asn1Optional.of(Asn1U32)) as Result.Ok).okValue(),
                            0u,
                        ).unwrap()
                    Result.Ok(Pair(flag, version))
                }
            }.unwrap()
        assertEquals(Pair(false, 5u), decoded)

        // Encoding the default explicitly must be rejected on parse.
        val explicitDefaultDer =
            write { w ->
                w.writeElement(
                    SequenceWriter.new { seqW -> seqW.writeElement(false, Asn1Bool) },
                    Asn1SequenceWriter,
                )
            }.unwrap()
        val defaultErr =
            parse(explicitDefaultDer) { p ->
                val seq = (p.readElement(Asn1Sequence) as Result.Ok).okValue()
                seq.parse { sp ->
                    fromOptionalDefault((sp.readElement(Asn1Optional.of(Asn1Bool)) as Result.Ok).okValue(), false)
                }
            }
        assertEquals(Result.Err<Boolean, ParseError>(ParseError.new(ParseErrorKind.EncodedDefault)), defaultErr)
    }

    @Test
    public fun testSequenceOfAndSetOfRoundtrip() {
        val items = listOf(10uL, 2uL, 300uL)
        val seqDer = writeSingle(SequenceOfWriter.new(items), Asn1SequenceOfWriter(Asn1U64)).unwrap()
        val parsedSeq = parseSingle(seqDer, Asn1SequenceOf.of(Asn1U64)).unwrap()
        assertEquals(items, parsedSeq.toList())

        val setDer = writeSingle(SetOfWriter.new(items), Asn1SetOfWriter(Asn1U64)).unwrap()
        val parsedSet = parseSingle(setDer, Asn1SetOf.of(Asn1U64)).unwrap()
        assertEquals(listOf(2uL, 10uL, 300uL), parsedSet.toList())
    }
}
