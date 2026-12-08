// port-lint: source tag.rs
package io.github.kotlinmania.asn1.tag

import io.github.kotlinmania.asn1.base128.base128Length
import io.github.kotlinmania.asn1.base128.readBase128Int
import io.github.kotlinmania.asn1.base128.writeBase128Int
import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.parser.ParseResult
import io.github.kotlinmania.asn1.writer.WriteBuf
import io.github.kotlinmania.asn1.writer.WriteUnitResult
import io.github.kotlinmania.rustlang.core.U128
import io.github.kotlinmania.rustlang.core.result.Result

public sealed class TagClass(
    public val value: Int,
) {
    public data object Universal : TagClass(0x0)

    public data object Application : TagClass(0x1)

    public data object ContextSpecific : TagClass(0x2)

    public data object Private : TagClass(0x3)

    public fun rustEquals(other: TagClass): Boolean = this == other

    public fun toByte(): Byte = value.toByte()

    public fun toUByte(): UByte = value.toUByte()

    public fun toShort(): Short = value.toShort()

    public fun toUShort(): UShort = value.toUShort()

    public fun toInt(): Int = value

    public fun toUInt(): UInt = value.toUInt()

    public fun toLong(): Long = value.toLong()

    public fun toULong(): ULong = value.toULong()
}

public open class Tag(
    internal var value: UInt,
    public var constructed: Boolean,
    internal var cls: TagClass,
) {
    public open fun clone(): Tag = Tag(value, constructed, cls)

    /**
     * Returns the tag's representation (including tag class and constructed
     * bits) as a `UByte` if the `value` component fits in a short form
     * (value < 31) or `null` if this is a long-form tag.
     */
    public open fun asU8(): UByte? {
        if (this.value >= 0x1fu) {
            return null
        }
        val clsBits = ((this.cls.toUByte()).toUInt() shl 6).toUByte()
        val constructedBit = if (this.constructed) CONSTRUCTED else 0u.toUByte()
        return clsBits or constructedBit or this.value.toUByte()
    }

    /**
     * Writes the tag's encoded representation (including tag class and
     * constructed bits) to a `WriteBuf`.
     */
    public open fun writeTo(dest: WriteBuf): WriteUnitResult {
        var b = ((this.cls.toUByte()).toUInt() shl 6).toUByte()
        if (this.constructed) {
            b = b or CONSTRUCTED
        }
        if (this.value >= 0x1fu) {
            b = b or 0x1fu.toUByte()
            when (val r = dest.pushByte(b)) {
                is Result.Ok -> r.okValue()
                is Result.Err -> return Result.Err(r.errValue())
            }
            val n128 = U128.fromUInt(this.value)
            val len = base128Length(n128)
            val origLen = dest.len()
            for (unused in 0 until len) {
                when (val r = dest.pushByte(0u.toUByte())) {
                    is Result.Ok -> r.okValue()
                    is Result.Err -> return Result.Err(r.errValue())
                }
            }
            val buf = MutableList(len) { 0u.toUByte() }
            writeBase128Int(buf, n128)
            val slice = dest.asMutSlice()
            for (i in 0 until len) {
                slice[origLen + i] = buf[i]
            }
        } else {
            b = b or this.value.toUByte()
            when (val r = dest.pushByte(b)) {
                is Result.Ok -> r.okValue()
                is Result.Err -> return Result.Err(r.errValue())
            }
        }
        return Result.Ok(Unit)
    }

    public open fun isConstructed(): Boolean = this.constructed

    public open fun cls(): TagClass = this.cls

    public open fun value(): UInt = this.value

    /**
     * Get the number of bytes needed to encode this tag.
     */
    public open fun encodedLength(): Int =
        if (this.value >= 0x1fu) {
            1 + base128Length(U128.fromUInt(this.value))
        } else {
            1
        }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is Tag) return false
        return value == other.value && constructed == other.constructed && cls == other.cls
    }

    override fun hashCode(): Int {
        var result = value.hashCode()
        result = 31 * result + constructed.hashCode()
        result = 31 * result + cls.hashCode()
        return result
    }

    override fun toString(): String = "Tag { value: $value, constructed: $constructed, class: $cls }"

    public companion object {
        /**
         * Parses a `Tag` from bytes and returns either the `Tag` and the
         * remaining bytes from the input or an error.
         */
        public fun fromBytes(data: List<UByte>): ParseResult<Pair<Tag, List<UByte>>> {
            val tag = data.firstOrNull() ?: return Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1)))
            var data1 = data.subList(1, data.size)
            var value = (tag and 0x1fu.toUByte()).toUInt()
            val constructed = (tag and CONSTRUCTED) == CONSTRUCTED
            val tagClassBits = (tag.toUInt() shr 6).toUByte()
            val cls =
                when (tagClassBits) {
                    TagClass.Universal.value.toUByte() -> TagClass.Universal
                    TagClass.Application.value.toUByte() -> TagClass.Application
                    TagClass.ContextSpecific.value.toUByte() -> TagClass.ContextSpecific
                    else -> {
                        check(tagClassBits == TagClass.Private.value.toUByte())
                        TagClass.Private
                    }
                }
            if (value == 0x1fu) {
                val (largeValue, rem) =
                    when (
                        val r =
                            readBase128Int(data1).mapErr { e ->
                                if (e.kind() is ParseErrorKind.ShortData) {
                                    e
                                } else {
                                    ParseError.new(ParseErrorKind.InvalidTag)
                                }
                            }
                    ) {
                        is Result.Ok -> r.okValue()
                        is Result.Err -> return Result.Err(r.errValue())
                    }
                data1 = rem
                if (largeValue > U128.fromUInt(UInt.MAX_VALUE)) {
                    return Result.Err(ParseError.new(ParseErrorKind.InvalidTag))
                }
                value = largeValue.toUInt()
                if (value < 0x1fu) {
                    return Result.Err(ParseError.new(ParseErrorKind.InvalidTag))
                }
            }
            return Result.Ok(Pair(Tag(value = value, constructed = constructed, cls = cls), data1))
        }

        public fun new(
            tag: UInt,
            cls: TagClass,
            constructed: Boolean,
        ): Tag = Tag(value = tag, constructed = constructed, cls = cls)

        /**
         * This is `public` for use in tests but is not considered part of the
         * supported API.
         */
        public fun primitive(tag: UInt): Tag = new(tag, TagClass.Universal, false)

        public fun constructed(tag: UInt): Tag = new(tag, TagClass.Universal, true)
    }
}

public val CONSTRUCTED: UByte = 0x20u.toUByte()
