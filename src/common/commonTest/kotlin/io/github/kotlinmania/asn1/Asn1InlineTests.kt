package io.github.kotlinmania.asn1

import io.github.kotlinmania.asn1.tag.Tag
import kotlin.test.Test
import kotlin.test.assertEquals

public class Asn1InlineTests {
    @Test
    public fun testImplicitTag() {
        val t = implicitTag(3u, Tag.primitive(2u))
        assertEquals(0x83u.toUByte(), t.asU8())
        val t1 = implicitTag(3u, Tag.constructed(2u))
        assertEquals(0xa3u.toUByte(), t1.asU8())
    }
}
