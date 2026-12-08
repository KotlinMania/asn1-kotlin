// port-lint: tests tag.rs
package io.github.kotlinmania.asn1.tag

import io.github.kotlinmania.asn1.ubytes
import io.github.kotlinmania.asn1.writer.WriteBuf
import io.github.kotlinmania.rustlang.core.result.Result
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

public class TagInlineTests {
    @Test
    public fun testConstructed() {
        for (i in 0 until 31) {
            val tag = Tag.constructed(i.toUInt())
            assertEquals((CONSTRUCTED.toInt() or i).toUByte(), tag.asU8())
            assertTrue(tag.isConstructed())
        }
    }

    @Test
    public fun testAsU8() {
        val cases =
            listOf(
                Pair(Tag.new(5u, TagClass.Application, true), 0x65u.toUByte()),
                Pair(Tag.new(5u, TagClass.Universal, false), 0x05u.toUByte()),
                Pair(Tag.new(0x1fu, TagClass.Universal, false), null),
            )
        for ((t, expected) in cases) {
            assertEquals(expected, t.asU8())
        }
    }

    @Test
    public fun testClass() {
        assertEquals(TagClass.Application, Tag.new(5u, TagClass.Application, true).cls())
    }

    @Test
    public fun testValue() {
        assertEquals(5u, Tag.new(5u, TagClass.Application, true).value())
    }

    @Test
    public fun testWriteTo() {
        val cases =
            listOf(
                Pair(Tag.new(5u, TagClass.Application, true), ubytes(0x65)),
                Pair(Tag.new(5u, TagClass.Universal, false), ubytes(0x05)),
                Pair(Tag.new(0x1fu, TagClass.Universal, false), ubytes(0x1f, 0x1f)),
            )
        for ((t, expected) in cases) {
            val buf = WriteBuf.new()
            t.writeTo(buf).unwrap()
            assertEquals(expected, buf.asSlice())
        }
    }

    @Test
    public fun testWriteToRoundtrip() {
        val tags =
            listOf(
                Tag.new(5u, TagClass.Application, true),
                Tag.new(5u, TagClass.Universal, false),
                Tag.new(0x1fu, TagClass.Universal, false),
                Tag.new(0u, TagClass.ContextSpecific, true),
                Tag.new(127u, TagClass.Private, false),
            )
        for (tag in tags) {
            val buf = WriteBuf.new()
            tag.writeTo(buf).unwrap()
            val (parsed, rest) = (Tag.fromBytes(buf.asSlice()) as Result.Ok).okValue()
            assertEquals(tag, parsed)
            assertTrue(rest.isEmpty())
        }
    }
}
