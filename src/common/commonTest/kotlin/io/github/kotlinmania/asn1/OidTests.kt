// port-lint: tests tests/oid_tests.rs
package io.github.kotlinmania.asn1

import io.github.kotlinmania.asn1.objectidentifier.ObjectIdentifier
import io.github.kotlinmania.asn1.objectidentifier.oid
import io.github.kotlinmania.asn1.parser.parseSingle
import io.github.kotlinmania.asn1.types.Asn1Oid
import io.github.kotlinmania.asn1.writer.writeSingle
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails

public class OidTests {
    @Test
    public fun testOidConstructorAndRoundtrip() {
        val sha256 = oid(2, 16, 840, 1, 101, 3, 4, 2, 1)
        assertEquals("2.16.840.1.101.3.4.2.1", sha256.toString())
        assertEquals(ObjectIdentifier.fromString("2.16.840.1.101.3.4.2.1")!!, sha256)

        val der = writeSingle(sha256, Asn1Oid).unwrap()
        val parsed = parseSingle(der, Asn1Oid).unwrap()
        assertEquals(sha256, parsed)
    }

    @Test
    public fun testOidInvalidArcsRejected() {
        assertFails { oid(1) }
        assertFails { oid(3, 0) }
        assertFails { oid(1, 40) }
    }
}
