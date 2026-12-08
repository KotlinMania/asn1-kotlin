// port-lint: tests base128.rs
package io.github.kotlinmania.asn1.base128

import io.github.kotlinmania.asn1.ubytes
import io.github.kotlinmania.rustlang.core.U128
import io.github.kotlinmania.rustlang.core.result.Result
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

public class Base128InlineTests {
    @Test
    public fun testReadOverflow() {
        val bufs =
            listOf(
                ubytes(
                    0x90,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                    0x80,
                ),
                ubytes(
                    0x83,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0xff,
                    0x80,
                ),
            )
        for (buf in bufs) {
            val result = readBase128Int(buf)
            assertTrue(result is Result.Err)
        }
    }

    @Test
    public fun testRoundtrip() {
        for (i in listOf(U128.ZERO, U128.fromInt(10), U128.MAX_VALUE)) {
            val buf = MutableList(32) { 0u.toUByte() }
            val length = writeBase128Int(buf, i)!!
            val parsed = (readBase128Int(buf.subList(0, length)) as Result.Ok).okValue()
            assertEquals(i, parsed.first)
            assertTrue(parsed.second.isEmpty())
        }
    }
}
