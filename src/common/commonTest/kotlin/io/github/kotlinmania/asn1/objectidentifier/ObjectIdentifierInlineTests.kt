// port-lint: tests object_identifier.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.asn1.objectidentifier

import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.ubytes
import io.github.kotlinmania.rustlang.core.result.Result
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

public class ObjectIdentifierInlineTests {
    @Test
    public fun testObjectIdentifierFromString() {
        val invalid =
            listOf(
                "",
                "1",
                "3.10",
                "1.50",
                "2.12.a3.4",
                "a.4",
                "1.a",
                ".2.5",
                "2..5",
                "2.5.",
                "1.3.6.1.4.1.1248.1.1.2.1.3.21.69.112.115.111.110.32.83.116.121.108.117.115.32.80.114.111.32.52.57.48.48.123.124412.31.213321.123.110.32.83.116.121.108.117.115.32.80.114.111.32.52.57.48.48.123.124412.31.213321.123",
            )
        for (value in invalid) {
            assertNull(ObjectIdentifier.fromString(value))
        }

        val valid =
            listOf(
                "2.5",
                "2.5.2",
                "1.2.840.113549",
                "1.2.3.4",
                "1.2.840.133549.1.1.5",
                "2.100.3",
                "2.1.750304883",
                "2.25.223663413560230117710484359924050447509",
                "2.25.340282366920938463463374607431768211455",
            )
        for (value in valid) {
            assertNotNull(ObjectIdentifier.fromString(value))
        }
    }

    @Test
    public fun testFromDer() {
        val longDer =
            ubytes(
                0x06,
                0x40,
                0x2b,
                0x06,
                0x01,
                0x04,
                0x01,
                0x89,
                0x60,
                0x01,
                0x01,
                0x02,
                0x01,
                0x03,
                0x15,
                0x45,
                0x70,
                0x73,
                0x6f,
                0x6e,
                0x20,
                0x53,
                0x74,
                0x79,
                0x6c,
                0x75,
                0x73,
                0x20,
                0x50,
                0x72,
                0x6f,
                0x20,
                0x34,
                0x39,
                0x30,
                0x30,
                0x7b,
                0x87,
                0xcb,
                0x7c,
                0x1f,
                0x8d,
                0x82,
                0x49,
                0x7b,
                0x2b,
                0x06,
                0x01,
                0x04,
                0x01,
                0x89,
                0x60,
                0x01,
                0x01,
                0x02,
                0x01,
                0x03,
                0x15,
                0x45,
                0x70,
                0x73,
                0x6f,
                0x6e,
                0x20,
            )
        assertEquals(
            Result.Err<ObjectIdentifier, ParseError>(ParseError.new(ParseErrorKind.OidTooLong)),
            ObjectIdentifier.fromDer(longDer),
        )
    }

    @Test
    public fun testFromDerUnchecked() {
        val cases =
            listOf(
                Pair("2.5", ubytes(0x55)),
                Pair("2.100.3", ubytes(0x81, 0x34, 0x03)),
            )
        for ((dottedString, der) in cases) {
            val data = UByteArray(MAX_OID_LENGTH) { idx -> if (idx < der.size) der[idx] else 0u.toUByte() }
            assertEquals(
                ObjectIdentifier.fromString(dottedString)!!,
                ObjectIdentifier.fromDerUnchecked(data, der.size.toUByte()),
            )
        }
    }

    @Test
    public fun testDebug() {
        val oid = ObjectIdentifier.fromString("1.2.3.4")!!
        assertEquals("ObjectIdentifier { oid: 1.2.3.4 }", oid.toDebugString())
    }

    @Test
    public fun testToString() {
        val valid =
            listOf(
                "0.4",
                "2.5",
                "2.5.2",
                "1.2.840.113549",
                "1.2.3.4",
                "1.2.840.133549.1.1.5",
                "2.100.3",
                "2.1.750304883",
                "2.25.223663413560230117710484359924050447509",
                "2.25.340282366920938463463374607431768211455",
            )
        for (value in valid) {
            assertEquals(value, ObjectIdentifier.fromString(value)!!.toString())
        }
    }
}
