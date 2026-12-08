// port-lint: tests bit_string.rs
package io.github.kotlinmania.asn1.bitstring

import io.github.kotlinmania.asn1.ubytes
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

public class BitStringInlineTests {
    @Test
    public fun testBitstringNew() {
        assertNull(BitString.new(ubytes('a'.code, 'b'.code, 'c'.code), 8u))
        assertNull(BitString.new(emptyList(), 2u))
        assertNull(BitString.new(ubytes(0xff), 1u))

        assertNotNull(BitString.new(ubytes(0xff), 0u))
        assertNotNull(BitString.new(ubytes(0xfe), 1u))
    }

    @Test
    public fun testOwnedBitstringNew() {
        assertNull(OwnedBitString.new(ubytes('a'.code, 'b'.code, 'c'.code), 8u))
        assertNull(OwnedBitString.new(emptyList(), 2u))
        assertNull(OwnedBitString.new(ubytes(0xff), 1u))

        assertNotNull(OwnedBitString.new(ubytes(0xff), 0u))
        assertNotNull(OwnedBitString.new(ubytes(0xfe), 1u))
    }

    @Test
    public fun testBitstringAsBytes() {
        val bs = BitString.new(ubytes(0xfe), 1u)!!
        assertEquals(ubytes(0xfe), bs.asBytes())
    }

    @Test
    public fun testBitstringPaddingBits() {
        val bs1 = BitString.new(ubytes(0xfe), 1u)!!
        assertEquals(1u.toUByte(), bs1.paddingBits())
        val bs2 = BitString.new(ubytes(0xe0), 5u)!!
        assertEquals(5u.toUByte(), bs2.paddingBits())
    }

    @Test
    public fun testBitstringHasBitSet() {
        val bs1 = BitString.new(ubytes(0x80), 0u)!!
        assertTrue(bs1.hasBitSet(0))
        assertFalse(bs1.hasBitSet(1))
        assertFalse(bs1.hasBitSet(7))
        // An arbitrary bit much bigger than the underlying size of the bitfield
        assertFalse(bs1.hasBitSet(50))

        val bs2 = BitString.new(ubytes(0xc0), 4u)!!
        // Padding bits should always return false when asking if the bit is set
        assertTrue(bs2.hasBitSet(0))
        assertTrue(bs2.hasBitSet(1))
        assertFalse(bs2.hasBitSet(2))
        assertFalse(bs2.hasBitSet(3))
        assertFalse(bs2.hasBitSet(4))
        assertFalse(bs2.hasBitSet(5))
        assertFalse(bs2.hasBitSet(6))
        assertFalse(bs2.hasBitSet(7))
    }
}
