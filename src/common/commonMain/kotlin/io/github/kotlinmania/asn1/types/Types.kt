// port-lint: source types.rs
package io.github.kotlinmania.asn1.types

import io.github.kotlinmania.asn1.bitstring.BitString
import io.github.kotlinmania.asn1.bitstring.OwnedBitString
import io.github.kotlinmania.asn1.explicitTag
import io.github.kotlinmania.asn1.implicitTag
import io.github.kotlinmania.asn1.objectidentifier.ObjectIdentifier
import io.github.kotlinmania.asn1.parser.Depth
import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.parser.ParseLocation
import io.github.kotlinmania.asn1.parser.ParseResult
import io.github.kotlinmania.asn1.parser.Parser
import io.github.kotlinmania.asn1.parser.parse
import io.github.kotlinmania.asn1.parser.parseAtDepth
import io.github.kotlinmania.asn1.parser.parseNested
import io.github.kotlinmania.asn1.parser.parseSingle
import io.github.kotlinmania.asn1.tag.Tag
import io.github.kotlinmania.asn1.writer.WriteBuf
import io.github.kotlinmania.asn1.writer.WriteError
import io.github.kotlinmania.asn1.writer.WriteUnitResult
import io.github.kotlinmania.asn1.writer.Writer
import io.github.kotlinmania.asn1.writer.lengthEncodingSize
import io.github.kotlinmania.rustlang.core.result.Result

/**
 * Any type that can be parsed as DER ASN.1.
 */
public interface Asn1Readable<T> {
    /**
     * Parse a value from the given parser.
     */
    public fun parse(parser: Parser): ParseResult<T>

    /**
     * Returns whether this type can parse values with the given tag.
     */
    public fun canParse(tag: Tag): Boolean
}

/**
 * Types with a fixed tag that can be parsed as DER ASN.1.
 */
public interface SimpleAsn1Readable<T> : Asn1Readable<T> {
    /** The ASN.1 tag that this type expects when parsing. */
    public val TAG: Tag

    /**
     * Parse the value from the given value-portion bytes (without tag or length).
     */
    public fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<T>

    override fun parse(parser: Parser): ParseResult<T> {
        val tlv =
            when (val res = parser.readTlv()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        if (!canParse(tlv.tag())) {
            return Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = tlv.tag())))
        }
        return parseData(tlv.data(), parser.depth())
    }

    override fun canParse(tag: Tag): Boolean = tag == TAG
}

/**
 * Any type that can be written as DER ASN.1.
 */
public interface Asn1Writable<in T> {
    /**
     * Write [value] (tag + length + content) to [dest].
     */
    public fun write(
        value: T,
        dest: Writer,
    ): WriteUnitResult

    /**
     * Get the complete encoded length (tag + length + content), if known.
     */
    public fun encodedLength(value: T): Int?
}

/**
 * Types with a fixed tag that can be written as DER ASN.1.
 */
public interface SimpleAsn1Writable<in T> : Asn1Writable<T> {
    /** The ASN.1 tag that this type uses when writing. */
    public val TAG: Tag

    /**
     * Write only [value]'s content bytes (without tag and length) to [dest].
     */
    public fun writeData(
        value: T,
        dest: WriteBuf,
    ): WriteUnitResult

    /**
     * Get the length of the content bytes (without tag and length bytes), if known.
     */
    public fun dataLength(value: T): Int?

    override fun write(
        value: T,
        dest: Writer,
    ): WriteUnitResult =
        dest.writeTlv(TAG, dataLength(value)) { buf ->
            writeData(value, buf)
        }

    override fun encodedLength(value: T): Int? {
        val len = dataLength(value) ?: return null
        return Tlv.fullLength(TAG, len)
    }
}

/**
 * A typeclass for types that can be parsed based on a `DEFINED BY` value.
 */
public interface Asn1DefinedByReadable<TItem, SelfType> {
    public fun parse(
        item: TItem,
        parser: Parser,
    ): ParseResult<SelfType>
}

/**
 * A typeclass for types that can be written based on a `DEFINED BY` value.
 */
public interface Asn1DefinedByWritable<TItem, SelfType> {
    public fun item(value: SelfType): TItem

    public fun write(
        value: SelfType,
        dest: Writer,
    ): WriteUnitResult

    public fun encodedLength(value: SelfType): Int?
}

/**
 * A TLV (type, length, value) represented as the tag and bytes content.
 * Generally used for parsing ASN.1 `ANY` values.
 */
public data class Tlv(
    internal val tag: Tag,
    internal val data: List<UByte>,
    internal val fullData: List<UByte>,
) {
    /** The tag portion of a TLV. */
    public fun tag(): Tag = tag

    /** The DER encoded tag. */
    public fun tagBytes(): List<UByte> = fullData.subList(0, tag.encodedLength())

    /** The value portion of the TLV. */
    public fun data(): List<UByte> = data

    /** The full DER encoded TLV. */
    public fun fullData(): List<UByte> = fullData

    /** Parse this TLV using [codec]. */
    public fun <T> parse(codec: Asn1Readable<T>): ParseResult<T> = parseSingle(fullData, codec)

    public companion object {
        internal fun fullLength(
            t: Tag,
            innerLength: Int,
        ): Int = t.encodedLength() + lengthEncodingSize(innerLength) + innerLength
    }
}

public object Asn1Tlv : Asn1Readable<Tlv>, Asn1Writable<Tlv> {
    override fun parse(parser: Parser): ParseResult<Tlv> = parser.readTlv()

    override fun canParse(tag: Tag): Boolean = true

    override fun write(
        value: Tlv,
        dest: Writer,
    ): WriteUnitResult =
        dest.writeTlv(value.tag, value.data.size) { buf ->
            buf.pushSlice(value.data)
        }

    override fun encodedLength(value: Tlv): Int = Tlv.fullLength(value.tag, value.data.size)
}

/** The ASN.1 NULL type. */
public typealias Null = Unit

public object Asn1Null : SimpleAsn1Readable<Unit>, SimpleAsn1Writable<Unit> {
    override val TAG: Tag = Tag.primitive(0x05u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Unit> =
        if (data.isEmpty()) {
            Result.Ok(Unit)
        } else {
            Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
        }

    override fun writeData(
        value: Unit,
        dest: WriteBuf,
    ): WriteUnitResult = Result.Ok(Unit)

    override fun dataLength(value: Unit): Int = 0
}

public object Asn1Bool : SimpleAsn1Readable<Boolean>, SimpleAsn1Writable<Boolean> {
    override val TAG: Tag = Tag.primitive(0x01u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Boolean> =
        if (data.size == 1 && data[0] == 0x00u.toUByte()) {
            Result.Ok(false)
        } else if (data.size == 1 && data[0] == 0xffu.toUByte()) {
            Result.Ok(true)
        } else {
            Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
        }

    override fun writeData(
        value: Boolean,
        dest: WriteBuf,
    ): WriteUnitResult = dest.pushByte(if (value) 0xffu else 0x00u)

    override fun dataLength(value: Boolean): Int = 1
}

public object Asn1Bytes : SimpleAsn1Readable<List<UByte>>, SimpleAsn1Writable<List<UByte>> {
    override val TAG: Tag = Tag.primitive(0x04u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<List<UByte>> = Result.Ok(data)

    override fun writeData(
        value: List<UByte>,
        dest: WriteBuf,
    ): WriteUnitResult = dest.pushSlice(value)

    override fun dataLength(value: List<UByte>): Int = value.size
}

public object Asn1ByteArray : SimpleAsn1Readable<ByteArray>, SimpleAsn1Writable<ByteArray> {
    override val TAG: Tag = Tag.primitive(0x04u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<ByteArray> = Result.Ok(ByteArray(data.size) { idx -> data[idx].toByte() })

    override fun writeData(
        value: ByteArray,
        dest: WriteBuf,
    ): WriteUnitResult = dest.pushBytes(value)

    override fun dataLength(value: ByteArray): Int = value.size
}

public class Asn1FixedBytes(
    private val length: Int,
) : SimpleAsn1Readable<List<UByte>>,
    SimpleAsn1Writable<List<UByte>> {
    override val TAG: Tag = Tag.primitive(0x04u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<List<UByte>> =
        if (data.size == length) {
            Result.Ok(data)
        } else {
            Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
        }

    override fun writeData(
        value: List<UByte>,
        dest: WriteBuf,
    ): WriteUnitResult {
        check(value.size == length) { "Expected byte slice of length $length, got ${value.size}" }
        return dest.pushSlice(value)
    }

    override fun dataLength(value: List<UByte>): Int = length
}

/**
 * Represents values that are encoded as an `OCTET STRING` containing an encoded TLV of type [T].
 */
public data class OctetStringEncoded<T>(
    private val value: T,
) {
    public fun get(): T = value

    public fun intoInner(): T = value

    public companion object {
        public fun <T> new(v: T): OctetStringEncoded<T> = OctetStringEncoded(v)
    }
}

public class Asn1OctetStringEncodedReader<T>(
    private val inner: Asn1Readable<T>,
) : SimpleAsn1Readable<OctetStringEncoded<T>> {
    override val TAG: Tag = Tag.primitive(0x04u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<OctetStringEncoded<T>> {
        val decoded =
            when (val res = parseNested(data, depth) { p -> p.readElement(inner) }) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        return Result.Ok(OctetStringEncoded.new(decoded))
    }
}

public class Asn1OctetStringEncodedWriter<T>(
    private val inner: Asn1Writable<T>,
) : SimpleAsn1Writable<OctetStringEncoded<T>> {
    override val TAG: Tag = Tag.primitive(0x04u)

    override fun writeData(
        value: OctetStringEncoded<T>,
        dest: WriteBuf,
    ): WriteUnitResult = inner.write(value.get(), Writer.new(dest))

    override fun dataLength(value: OctetStringEncoded<T>): Int? = inner.encodedLength(value.get())
}

public class Asn1OctetStringEncoded<T, C>(
    private val codec: C,
) : SimpleAsn1Readable<OctetStringEncoded<T>>,
    SimpleAsn1Writable<OctetStringEncoded<T>>
    where C : Asn1Readable<T>, C : Asn1Writable<T> {
    override val TAG: Tag = Tag.primitive(0x04u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<OctetStringEncoded<T>> = Asn1OctetStringEncodedReader(codec).parseData(data, depth)

    override fun writeData(
        value: OctetStringEncoded<T>,
        dest: WriteBuf,
    ): WriteUnitResult = Asn1OctetStringEncodedWriter(codec).writeData(value, dest)

    override fun dataLength(value: OctetStringEncoded<T>): Int? = Asn1OctetStringEncodedWriter(codec).dataLength(value)
}

private fun isValidUtf8(bytes: List<UByte>): Boolean {
    var i = 0
    val n = bytes.size
    while (i < n) {
        val b0 = bytes[i].toInt()
        when {
            b0 <= 0x7F -> i += 1
            b0 in 0xC2..0xDF -> {
                if (i + 1 >= n) return false
                val b1 = bytes[i + 1].toInt()
                if (b1 !in 0x80..0xBF) return false
                i += 2
            }
            b0 == 0xE0 -> {
                if (i + 2 >= n) return false
                val b1 = bytes[i + 1].toInt()
                val b2 = bytes[i + 2].toInt()
                if (b1 !in 0xA0..0xBF || b2 !in 0x80..0xBF) return false
                i += 3
            }
            b0 in 0xE1..0xEC || b0 in 0xEE..0xEF -> {
                if (i + 2 >= n) return false
                val b1 = bytes[i + 1].toInt()
                val b2 = bytes[i + 2].toInt()
                if (b1 !in 0x80..0xBF || b2 !in 0x80..0xBF) return false
                i += 3
            }
            b0 == 0xED -> {
                if (i + 2 >= n) return false
                val b1 = bytes[i + 1].toInt()
                val b2 = bytes[i + 2].toInt()
                if (b1 !in 0x80..0x9F || b2 !in 0x80..0xBF) return false
                i += 3
            }
            b0 == 0xF0 -> {
                if (i + 3 >= n) return false
                val b1 = bytes[i + 1].toInt()
                val b2 = bytes[i + 2].toInt()
                val b3 = bytes[i + 3].toInt()
                if (b1 !in 0x90..0xBF || b2 !in 0x80..0xBF || b3 !in 0x80..0xBF) return false
                i += 4
            }
            b0 in 0xF1..0xF3 -> {
                if (i + 3 >= n) return false
                val b1 = bytes[i + 1].toInt()
                val b2 = bytes[i + 2].toInt()
                val b3 = bytes[i + 3].toInt()
                if (b1 !in 0x80..0xBF || b2 !in 0x80..0xBF || b3 !in 0x80..0xBF) return false
                i += 4
            }
            b0 == 0xF4 -> {
                if (i + 3 >= n) return false
                val b1 = bytes[i + 1].toInt()
                val b2 = bytes[i + 2].toInt()
                val b3 = bytes[i + 3].toInt()
                if (b1 !in 0x80..0x8F || b2 !in 0x80..0xBF || b3 !in 0x80..0xBF) return false
                i += 4
            }
            else -> return false
        }
    }
    return true
}

private fun decodeUtf8OrNull(bytes: List<UByte>): String? {
    if (!isValidUtf8(bytes)) return null
    return ByteArray(bytes.size) { idx -> bytes[idx].toByte() }.decodeToString()
}

private fun stringToUByteList(s: String): List<UByte> = s.encodeToByteArray().map { it.toUByte() }

private fun isAsciiDigitByte(b: UByte): Boolean = b in 0x30u.toUByte()..0x39u.toUByte()

/**
 * Type for ASN.1 `PrintableString`.
 */
public data class PrintableString(
    private val value: String,
) {
    public fun asStr(): String = value

    public companion object : SimpleAsn1Readable<PrintableString>, SimpleAsn1Writable<PrintableString> {
        override val TAG: Tag = Tag.primitive(0x13u)

        public fun new(s: String): PrintableString? =
            if (verify(stringToUByteList(s))) PrintableString(s) else null

        internal fun newFromBytes(s: List<UByte>): PrintableString? =
            if (verify(s)) decodeUtf8OrNull(s)?.let { PrintableString(it) } else null

        private fun verify(data: List<UByte>): Boolean {
            for (b in data) {
                val c = b.toInt()
                val ok =
                    (c in 'A'.code..'Z'.code) ||
                        (c in 'a'.code..'z'.code) ||
                        (c in '0'.code..'9'.code) ||
                        c == ' '.code ||
                        c == '\''.code ||
                        c == '('.code ||
                        c == ')'.code ||
                        c == '+'.code ||
                        c == ','.code ||
                        c == '-'.code ||
                        c == '.'.code ||
                        c == '/'.code ||
                        c == ':'.code ||
                        c == '='.code ||
                        c == '?'.code
                if (!ok) return false
            }
            return true
        }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<PrintableString> =
            newFromBytes(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: PrintableString,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushBytes(value.value.encodeToByteArray())

        override fun dataLength(value: PrintableString): Int = value.value.encodeToByteArray().size
    }
}

public typealias Asn1PrintableString = PrintableString.Companion

/**
 * Type for ASN.1 `NumericString` (only digits and spaces).
 */
public data class NumericString(
    private val value: String,
) {
    public fun asStr(): String = value

    public companion object : SimpleAsn1Readable<NumericString>, SimpleAsn1Writable<NumericString> {
        override val TAG: Tag = Tag.primitive(0x12u)

        public fun new(s: String): NumericString? =
            if (verify(stringToUByteList(s))) NumericString(s) else null

        internal fun newFromBytes(s: List<UByte>): NumericString? =
            if (verify(s)) decodeUtf8OrNull(s)?.let { NumericString(it) } else null

        private fun verify(data: List<UByte>): Boolean =
            data.all { b -> isAsciiDigitByte(b) || b == 0x20u.toUByte() }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<NumericString> =
            newFromBytes(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: NumericString,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushBytes(value.value.encodeToByteArray())

        override fun dataLength(value: NumericString): Int = value.value.encodeToByteArray().size
    }
}

public typealias Asn1NumericString = NumericString.Companion

/**
 * Type for ASN.1 `IA5String`.
 */
public data class IA5String(
    private val value: String,
) {
    public fun asStr(): String = value

    public companion object : SimpleAsn1Readable<IA5String>, SimpleAsn1Writable<IA5String> {
        override val TAG: Tag = Tag.primitive(0x16u)

        public fun new(s: String): IA5String? =
            if (verify(stringToUByteList(s))) IA5String(s) else null

        internal fun newFromBytes(s: List<UByte>): IA5String? =
            if (verify(s)) decodeUtf8OrNull(s)?.let { IA5String(it) } else null

        private fun verify(s: List<UByte>): Boolean = s.all { b -> b <= 0x7fu.toUByte() }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<IA5String> =
            newFromBytes(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: IA5String,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushBytes(value.value.encodeToByteArray())

        override fun dataLength(value: IA5String): Int = value.value.encodeToByteArray().size
    }
}

public typealias Asn1IA5String = IA5String.Companion

/**
 * Type for ASN.1 `UTF8String`.
 */
public data class Utf8String(
    private val value: String,
) {
    public fun asStr(): String = value

    public companion object : SimpleAsn1Readable<Utf8String>, SimpleAsn1Writable<Utf8String> {
        override val TAG: Tag = Tag.primitive(0x0cu)

        public fun new(s: String): Utf8String = Utf8String(s)

        internal fun newFromBytes(s: List<UByte>): Utf8String? =
            decodeUtf8OrNull(s)?.let { Utf8String(it) }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<Utf8String> =
            newFromBytes(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: Utf8String,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushBytes(value.value.encodeToByteArray())

        override fun dataLength(value: Utf8String): Int = value.value.encodeToByteArray().size
    }
}

public typealias Asn1Utf8String = Utf8String.Companion

/**
 * Type for ASN.1 `VisibleString`.
 */
public data class VisibleString(
    private val value: String,
) {
    public fun asStr(): String = value

    public companion object : SimpleAsn1Readable<VisibleString>, SimpleAsn1Writable<VisibleString> {
        override val TAG: Tag = Tag.primitive(0x1au)

        public fun new(s: String): VisibleString? =
            if (verify(stringToUByteList(s))) VisibleString(s) else null

        internal fun newFromBytes(s: List<UByte>): VisibleString? =
            if (verify(s)) decodeUtf8OrNull(s)?.let { VisibleString(it) } else null

        private fun verify(s: List<UByte>): Boolean =
            s.all { b ->
                val c = b.toInt()
                c in 0x20..0x7e
            }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<VisibleString> =
            newFromBytes(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: VisibleString,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushBytes(value.value.encodeToByteArray())

        override fun dataLength(value: VisibleString): Int = value.value.encodeToByteArray().size
    }
}

public typealias Asn1VisibleString = VisibleString.Companion

/**
 * Type for ASN.1 `BMPString` (validated UTF-16-BE bytes).
 */
public data class BMPString(
    private val value: List<UByte>,
) {
    public fun asUtf16BeBytes(): List<UByte> = value

    public companion object : SimpleAsn1Readable<BMPString>, SimpleAsn1Writable<BMPString> {
        override val TAG: Tag = Tag.primitive(0x1eu)

        public fun new(b: List<UByte>): BMPString? =
            if (verify(b)) BMPString(b) else null

        private fun verify(b: List<UByte>): Boolean {
            if (b.size % 2 != 0) return false
            var i = 0
            while (i < b.size) {
                val unit = (b[i].toInt() shl 8) or b[i + 1].toInt()
                if (unit in 0xD800..0xDBFF) {
                    if (i + 3 >= b.size) return false
                    val low = (b[i + 2].toInt() shl 8) or b[i + 3].toInt()
                    if (low !in 0xDC00..0xDFFF) return false
                    i += 4
                } else if (unit in 0xDC00..0xDFFF) {
                    return false
                } else {
                    i += 2
                }
            }
            return true
        }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<BMPString> =
            new(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: BMPString,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.asUtf16BeBytes())

        override fun dataLength(value: BMPString): Int = value.asUtf16BeBytes().size
    }
}

public typealias Asn1BMPString = BMPString.Companion

/**
 * Type for ASN.1 `UniversalString` (validated UTF-32-BE bytes).
 */
public data class UniversalString(
    private val value: List<UByte>,
) {
    public fun asUtf32BeBytes(): List<UByte> = value

    public companion object : SimpleAsn1Readable<UniversalString>, SimpleAsn1Writable<UniversalString> {
        override val TAG: Tag = Tag.primitive(0x1cu)

        public fun new(b: List<UByte>): UniversalString? =
            if (verify(b)) UniversalString(b) else null

        private fun verify(b: List<UByte>): Boolean {
            if (b.size % 4 != 0) return false
            var i = 0
            while (i < b.size) {
                val cp =
                    (b[i].toUInt() shl 24) or
                        (b[i + 1].toUInt() shl 16) or
                        (b[i + 2].toUInt() shl 8) or
                        b[i + 3].toUInt()
                if (cp > 0x10FFFFu || (cp in 0xD800u..0xDFFFu)) {
                    return false
                }
                i += 4
            }
            return true
        }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<UniversalString> =
            new(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: UniversalString,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.asUtf32BeBytes())

        override fun dataLength(value: UniversalString): Int = value.asUtf32BeBytes().size
    }
}

public typealias Asn1UniversalString = UniversalString.Companion

internal fun bigintBitLength(data: List<UByte>): Int {
    if ((data[0].toInt() and 0x80) == 0) {
        // Non-negative: strip the 0x00 sign byte if present.
        val stripped = if (data[0] == 0x00u.toUByte()) data.subList(1, data.size) else data
        return if (stripped.isEmpty()) {
            0
        } else {
            val b = stripped[0]
            (stripped.size - 1) * 8 + (8 - b.countLeadingZeroBits())
        }
    } else {
        // Negative: bit length of the magnitude.
        val skip = data.takeWhile { it == 0xffu.toUByte() }.size
        if (skip == data.size) {
            return 1 // -1
        }
        val inv = data[skip].inv()
        val bits = (data.size - skip - 1) * 8 + (8 - inv.countLeadingZeroBits())
        val pow2 =
            inv.countOneBits() == 8 - inv.countLeadingZeroBits() &&
                data.subList(skip + 1, data.size).all { it == 0x00u.toUByte() }
        return bits + if (pow2) 1 else 0
    }
}

internal fun validateInteger(
    data: List<UByte>,
    signed: Boolean,
): ParseResult<Unit> {
    if (data.isEmpty()) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    // Ensure integer is minimally encoded
    if (data.size > 1 &&
        (
            (data[0] == 0x00u.toUByte() && (data[1].toInt() and 0x80) == 0) ||
                (data[0] == 0xffu.toUByte() && (data[1].toInt() and 0x80) == 0x80)
        )
    ) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    // Reject negatives for unsigned types.
    if (!signed && (data[0].toInt() and 0x80) == 0x80) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    return Result.Ok(Unit)
}

private fun parseSignedIntValue(
    data: List<UByte>,
    byteWidth: Int,
): ParseResult<Long> {
    when (val res = validateInteger(data, true)) {
        is Result.Ok -> Unit
        is Result.Err -> return Result.Err(res.errValue())
    }
    if (data.size > byteWidth) {
        return Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow))
    }
    var acc = if ((data[0].toInt() and 0x80) != 0) -1L else 0L
    for (b in data) {
        acc = (acc shl 8) or b.toLong()
    }
    return Result.Ok(acc)
}

private fun parseUnsignedIntValue(
    data: List<UByte>,
    byteWidth: Int,
): ParseResult<ULong> {
    when (val res = validateInteger(data, false)) {
        is Result.Ok -> Unit
        is Result.Err -> return Result.Err(res.errValue())
    }
    var trimmed = data
    if (trimmed.size == byteWidth + 1 && trimmed[0] == 0x00u.toUByte()) {
        trimmed = trimmed.subList(1, trimmed.size)
    }
    if (trimmed.size > byteWidth) {
        return Result.Err(ParseError.new(ParseErrorKind.IntegerOverflow))
    }
    var acc = 0uL
    for (b in trimmed) {
        acc = (acc shl 8) or b.toULong()
    }
    return Result.Ok(acc)
}

private fun signedDataLength64(value: Long): Int {
    val z = (value xor (value shr 63)).countLeadingZeroBits()
    return (64 + 8 - z) / 8
}

private fun writeSignedBytes64(
    value: Long,
    byteWidth: Int,
    dest: WriteBuf,
): WriteUnitResult {
    val numBytes = signedDataLength64(value)
    val start = byteWidth - numBytes
    for (idx in start until byteWidth) {
        val shift = (byteWidth - 1 - idx) * 8
        when (val res = dest.pushByte(((value ushr shift) and 0xffL).toUByte())) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(res.errValue())
        }
    }
    return Result.Ok(Unit)
}

private fun unsignedDataLength64(value: ULong): Int {
    val z = value.countLeadingZeroBits()
    return (64 + 8 - z) / 8
}

private fun writeUnsignedBytes64(
    value: ULong,
    byteWidth: Int,
    dest: WriteBuf,
): WriteUnitResult {
    val numBytes = unsignedDataLength64(value)
    if (numBytes > byteWidth) {
        when (val res = dest.pushByte(0x00u)) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(res.errValue())
        }
    }
    val payloadBytes = numBytes.coerceAtMost(byteWidth)
    val start = byteWidth - payloadBytes
    for (idx in start until byteWidth) {
        val shift = (byteWidth - 1 - idx) * 8
        when (val res = dest.pushByte(((value shr shift) and 0xffuL).toUByte())) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(res.errValue())
        }
    }
    return Result.Ok(Unit)
}

public object Asn1I8 : SimpleAsn1Readable<Byte>, SimpleAsn1Writable<Byte> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Byte> = parseSignedIntValue(data, 1).map { it.toByte() }

    override fun writeData(
        value: Byte,
        dest: WriteBuf,
    ): WriteUnitResult = writeSignedBytes64(value.toLong(), 1, dest)

    override fun dataLength(value: Byte): Int = signedDataLength64(value.toLong())
}

public object Asn1U8 : SimpleAsn1Readable<UByte>, SimpleAsn1Writable<UByte> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<UByte> = parseUnsignedIntValue(data, 1).map { it.toUByte() }

    override fun writeData(
        value: UByte,
        dest: WriteBuf,
    ): WriteUnitResult = writeUnsignedBytes64(value.toULong(), 1, dest)

    override fun dataLength(value: UByte): Int = unsignedDataLength64(value.toULong())
}

public object Asn1I16 : SimpleAsn1Readable<Short>, SimpleAsn1Writable<Short> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Short> = parseSignedIntValue(data, 2).map { it.toShort() }

    override fun writeData(
        value: Short,
        dest: WriteBuf,
    ): WriteUnitResult = writeSignedBytes64(value.toLong(), 2, dest)

    override fun dataLength(value: Short): Int = signedDataLength64(value.toLong())
}

public object Asn1U16 : SimpleAsn1Readable<UShort>, SimpleAsn1Writable<UShort> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<UShort> = parseUnsignedIntValue(data, 2).map { it.toUShort() }

    override fun writeData(
        value: UShort,
        dest: WriteBuf,
    ): WriteUnitResult = writeUnsignedBytes64(value.toULong(), 2, dest)

    override fun dataLength(value: UShort): Int = unsignedDataLength64(value.toULong())
}

public object Asn1I32 : SimpleAsn1Readable<Int>, SimpleAsn1Writable<Int> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Int> = parseSignedIntValue(data, 4).map { it.toInt() }

    override fun writeData(
        value: Int,
        dest: WriteBuf,
    ): WriteUnitResult = writeSignedBytes64(value.toLong(), 4, dest)

    override fun dataLength(value: Int): Int = signedDataLength64(value.toLong())
}

public object Asn1U32 : SimpleAsn1Readable<UInt>, SimpleAsn1Writable<UInt> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<UInt> = parseUnsignedIntValue(data, 4).map { it.toUInt() }

    override fun writeData(
        value: UInt,
        dest: WriteBuf,
    ): WriteUnitResult = writeUnsignedBytes64(value.toULong(), 4, dest)

    override fun dataLength(value: UInt): Int = unsignedDataLength64(value.toULong())
}

public object Asn1I64 : SimpleAsn1Readable<Long>, SimpleAsn1Writable<Long> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Long> = parseSignedIntValue(data, 8)

    override fun writeData(
        value: Long,
        dest: WriteBuf,
    ): WriteUnitResult = writeSignedBytes64(value, 8, dest)

    override fun dataLength(value: Long): Int = signedDataLength64(value)
}

public object Asn1U64 : SimpleAsn1Readable<ULong>, SimpleAsn1Writable<ULong> {
    override val TAG: Tag = Tag.primitive(0x02u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<ULong> = parseUnsignedIntValue(data, 8)

    override fun writeData(
        value: ULong,
        dest: WriteBuf,
    ): WriteUnitResult = writeUnsignedBytes64(value, 8, dest)

    override fun dataLength(value: ULong): Int = unsignedDataLength64(value)
}

/**
 * Arbitrary sized unsigned integer. Contents always match minimal DER encoding.
 */
public data class BigUint(
    private val data: List<UByte>,
) {
    /** Returns the contents of the integer as big-endian bytes. */
    public fun asBytes(): List<UByte> = data

    public companion object : SimpleAsn1Readable<BigUint>, SimpleAsn1Writable<BigUint> {
        override val TAG: Tag = Tag.primitive(0x02u)

        public fun new(data: List<UByte>): BigUint? =
            when (validateInteger(data, false)) {
                is Result.Ok -> BigUint(data)
                is Result.Err -> null
            }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<BigUint> =
            new(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: BigUint,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.asBytes())

        override fun dataLength(value: BigUint): Int = value.asBytes().size
    }
}

public typealias Asn1BigUint = BigUint.Companion

/**
 * Arbitrary sized unsigned integer which owns its data.
 */
public data class OwnedBigUint(
    private val data: MutableList<UByte>,
) {
    public fun asBytes(): List<UByte> = data

    public companion object : SimpleAsn1Readable<OwnedBigUint>, SimpleAsn1Writable<OwnedBigUint> {
        override val TAG: Tag = Tag.primitive(0x02u)

        public fun new(data: MutableList<UByte>): OwnedBigUint? =
            when (validateInteger(data, false)) {
                is Result.Ok -> OwnedBigUint(data)
                is Result.Err -> null
            }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<OwnedBigUint> =
            new(data.toMutableList())?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: OwnedBigUint,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.asBytes())

        override fun dataLength(value: OwnedBigUint): Int = value.asBytes().size
    }
}

public typealias Asn1OwnedBigUint = OwnedBigUint.Companion

/**
 * Arbitrary sized signed integer. Contents always match minimal DER encoding.
 */
public data class BigInt(
    private val data: List<UByte>,
) {
    public fun asBytes(): List<UByte> = data

    public fun isNegative(): Boolean = (data[0].toInt() and 0x80) == 0x80

    public fun bitLength(): Int = bigintBitLength(data)

    public companion object : SimpleAsn1Readable<BigInt>, SimpleAsn1Writable<BigInt> {
        override val TAG: Tag = Tag.primitive(0x02u)

        public fun new(data: List<UByte>): BigInt? =
            when (validateInteger(data, true)) {
                is Result.Ok -> BigInt(data)
                is Result.Err -> null
            }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<BigInt> =
            new(data)?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: BigInt,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.asBytes())

        override fun dataLength(value: BigInt): Int = value.asBytes().size
    }
}

public typealias Asn1BigInt = BigInt.Companion

/**
 * Arbitrary sized signed integer which owns its contents.
 */
public data class OwnedBigInt(
    private val data: MutableList<UByte>,
) {
    public fun asBytes(): List<UByte> = data

    public fun isNegative(): Boolean = (data[0].toInt() and 0x80) == 0x80

    public fun bitLength(): Int = bigintBitLength(data)

    public companion object : SimpleAsn1Readable<OwnedBigInt>, SimpleAsn1Writable<OwnedBigInt> {
        override val TAG: Tag = Tag.primitive(0x02u)

        public fun new(data: MutableList<UByte>): OwnedBigInt? =
            when (validateInteger(data, true)) {
                is Result.Ok -> OwnedBigInt(data)
                is Result.Err -> null
            }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<OwnedBigInt> =
            new(data.toMutableList())?.let { Result.Ok(it) }
                ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))

        override fun writeData(
            value: OwnedBigInt,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.asBytes())

        override fun dataLength(value: OwnedBigInt): Int = value.asBytes().size
    }
}

public typealias Asn1OwnedBigInt = OwnedBigInt.Companion

public object Asn1Oid : SimpleAsn1Readable<ObjectIdentifier>, SimpleAsn1Writable<ObjectIdentifier> {
    override val TAG: Tag = Tag.primitive(0x06u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<ObjectIdentifier> = ObjectIdentifier.fromDer(data)

    override fun writeData(
        value: ObjectIdentifier,
        dest: WriteBuf,
    ): WriteUnitResult = dest.pushSlice(value.asDer())

    override fun dataLength(value: ObjectIdentifier): Int = value.asDer().size
}

public typealias Asn1ObjectIdentifier = Asn1Oid

public object Asn1BitString : SimpleAsn1Readable<BitString>, SimpleAsn1Writable<BitString> {
    override val TAG: Tag = Tag.primitive(0x03u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<BitString> {
        if (data.isEmpty()) {
            return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
        }
        return BitString
            .new(data.subList(1, data.size), data[0])
            ?.let { Result.Ok(it) }
            ?: Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }

    override fun writeData(
        value: BitString,
        dest: WriteBuf,
    ): WriteUnitResult {
        when (val res = dest.pushByte(value.paddingBits())) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(res.errValue())
        }
        return dest.pushSlice(value.asBytes())
    }

    override fun dataLength(value: BitString): Int = 1 + value.asBytes().size
}

public object Asn1OwnedBitString :
    SimpleAsn1Readable<OwnedBitString>,
    SimpleAsn1Writable<OwnedBitString> {
    override val TAG: Tag = Tag.primitive(0x03u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<OwnedBitString> {
        val bs =
            when (val res = Asn1BitString.parseData(data, depth)) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        val owned = OwnedBitString.new(bs.asBytes().toMutableList(), bs.paddingBits())!!
        return Result.Ok(owned)
    }

    override fun writeData(
        value: OwnedBitString,
        dest: WriteBuf,
    ): WriteUnitResult = Asn1BitString.writeData(value.asBitstring(), dest)

    override fun dataLength(value: OwnedBitString): Int = Asn1BitString.dataLength(value.asBitstring())
}

private class ByteCursor(
    var bytes: List<UByte>,
)

private fun readByte(cursor: ByteCursor): ParseResult<UByte> {
    if (cursor.bytes.isEmpty()) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    val b = cursor.bytes[0]
    cursor.bytes = cursor.bytes.subList(1, cursor.bytes.size)
    return Result.Ok(b)
}

private fun readDigit(cursor: ByteCursor): ParseResult<UByte> {
    val b =
        when (val res = readByte(cursor)) {
            is Result.Ok -> res.okValue()
            is Result.Err -> return Result.Err(res.errValue())
        }
    if (!isAsciiDigitByte(b)) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    return Result.Ok((b.toInt() - '0'.code).toUByte())
}

private fun read2Digits(cursor: ByteCursor): ParseResult<UByte> {
    val d1 =
        when (val res = readDigit(cursor)) {
            is Result.Ok -> res.okValue().toInt()
            is Result.Err -> return Result.Err(res.errValue())
        }
    val d2 =
        when (val res = readDigit(cursor)) {
            is Result.Ok -> res.okValue().toInt()
            is Result.Err -> return Result.Err(res.errValue())
        }
    return Result.Ok((d1 * 10 + d2).toUByte())
}

private fun read4Digits(cursor: ByteCursor): ParseResult<UShort> {
    val d1 =
        when (val res = readDigit(cursor)) {
            is Result.Ok -> res.okValue().toInt()
            is Result.Err -> return Result.Err(res.errValue())
        }
    val d2 =
        when (val res = readDigit(cursor)) {
            is Result.Ok -> res.okValue().toInt()
            is Result.Err -> return Result.Err(res.errValue())
        }
    val d3 =
        when (val res = readDigit(cursor)) {
            is Result.Ok -> res.okValue().toInt()
            is Result.Err -> return Result.Err(res.errValue())
        }
    val d4 =
        when (val res = readDigit(cursor)) {
            is Result.Ok -> res.okValue().toInt()
            is Result.Err -> return Result.Err(res.errValue())
        }
    return Result.Ok((d1 * 1000 + d2 * 100 + d3 * 10 + d4).toUShort())
}

private fun validateDate(
    year: UShort,
    month: UByte,
    day: UByte,
): ParseResult<Unit> {
    if (day < 1u.toUByte()) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    val y = year.toInt()
    val daysInMonth =
        when (month.toInt()) {
            1, 3, 5, 7, 8, 10, 12 -> 31
            4, 6, 9, 11 -> 30
            2 -> if ((y % 4 == 0 && y % 100 != 0) || y % 400 == 0) 29 else 28
            else -> return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
        }
    if (day.toInt() > daysInMonth) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    return Result.Ok(Unit)
}

private fun readTzAndFinish(cursor: ByteCursor): ParseResult<Unit> {
    val tz =
        when (val res = readByte(cursor)) {
            is Result.Ok -> res.okValue()
            is Result.Err -> return Result.Err(res.errValue())
        }
    if (tz != 'Z'.code.toUByte() || cursor.bytes.isNotEmpty()) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    return Result.Ok(Unit)
}

private fun pushTwoDigits(
    dest: WriteBuf,
    value: UByte,
): WriteUnitResult {
    val v = value.toInt()
    when (val res = dest.pushByte(('0'.code + ((v / 10) % 10)).toUByte())) {
        is Result.Ok -> Unit
        is Result.Err -> return Result.Err(res.errValue())
    }
    return dest.pushByte(('0'.code + (v % 10)).toUByte())
}

private fun pushFourDigits(
    dest: WriteBuf,
    value: UShort,
): WriteUnitResult {
    val v = value.toInt()
    val digits =
        listOf(
            ('0'.code + ((v / 1000) % 10)).toUByte(),
            ('0'.code + ((v / 100) % 10)).toUByte(),
            ('0'.code + ((v / 10) % 10)).toUByte(),
            ('0'.code + (v % 10)).toUByte(),
        )
    return dest.pushSlice(digits)
}

/**
 * A structure representing a (UTC timezone) date and time.
 */
public data class DateTime(
    internal val year: UShort,
    internal val month: UByte,
    internal val day: UByte,
    internal val hour: UByte,
    internal val minute: UByte,
    internal val second: UByte,
) : Comparable<DateTime> {
    public fun year(): UShort = year

    public fun month(): UByte = month

    public fun day(): UByte = day

    public fun hour(): UByte = hour

    public fun minute(): UByte = minute

    public fun second(): UByte = second

    override fun compareTo(other: DateTime): Int {
        var cmp = year.compareTo(other.year)
        if (cmp != 0) return cmp
        cmp = month.compareTo(other.month)
        if (cmp != 0) return cmp
        cmp = day.compareTo(other.day)
        if (cmp != 0) return cmp
        cmp = hour.compareTo(other.hour)
        if (cmp != 0) return cmp
        cmp = minute.compareTo(other.minute)
        if (cmp != 0) return cmp
        return second.compareTo(other.second)
    }

    public companion object {
        public fun new(
            year: UShort,
            month: UByte,
            day: UByte,
            hour: UByte,
            minute: UByte,
            second: UByte,
        ): ParseResult<DateTime> {
            if (hour > 23u.toUByte() || minute > 59u.toUByte() || second > 59u.toUByte()) {
                return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
            }
            when (val res = validateDate(year, month, day)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            return Result.Ok(DateTime(year, month, day, hour, minute, second))
        }
    }
}

/**
 * Used for parsing and writing ASN.1 `UTC TIME` values.
 */
public data class UtcTime(
    private val datetime: DateTime,
) {
    public fun asDatetime(): DateTime = datetime

    public companion object : SimpleAsn1Readable<UtcTime>, SimpleAsn1Writable<UtcTime> {
        override val TAG: Tag = Tag.primitive(0x17u)

        public fun new(dt: DateTime): ParseResult<UtcTime> {
            if (dt.year() < 1950u.toUShort() || dt.year() >= 2050u.toUShort()) {
                return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
            }
            return Result.Ok(UtcTime(dt))
        }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<UtcTime> {
            val cursor = ByteCursor(data)
            val yearTwo =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue().toUShort()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val month =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val day =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val year =
                if (yearTwo >= 50u.toUShort()) {
                    (1900u + yearTwo).toUShort()
                } else {
                    (2000u + yearTwo).toUShort()
                }
            val hour =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val minute =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val second =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            when (val res = readTzAndFinish(cursor)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            val dt =
                when (val res = DateTime.new(year, month, day, hour, minute, second)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return new(dt)
        }

        override fun writeData(
            value: UtcTime,
            dest: WriteBuf,
        ): WriteUnitResult {
            val dt = value.asDatetime()
            val y = dt.year().toInt()
            val shortYear =
                if (y in 1950 until 2000) {
                    y - 1900
                } else {
                    check(y in 2000 until 2050)
                    y - 2000
                }
            val parts =
                listOf(
                    pushTwoDigits(dest, shortYear.toUByte()),
                    pushTwoDigits(dest, dt.month()),
                    pushTwoDigits(dest, dt.day()),
                    pushTwoDigits(dest, dt.hour()),
                    pushTwoDigits(dest, dt.minute()),
                    pushTwoDigits(dest, dt.second()),
                    dest.pushByte('Z'.code.toUByte()),
                )
            for (res in parts) {
                if (res is Result.Err) return Result.Err(res.errValue())
            }
            return Result.Ok(Unit)
        }

        override fun dataLength(value: UtcTime): Int = 13
    }
}

public typealias Asn1UtcTime = UtcTime.Companion

/**
 * Used for parsing and writing ASN.1 `GENERALIZED TIME` values used in X.509.
 */
public data class X509GeneralizedTime(
    private val datetime: DateTime,
) {
    public fun asDatetime(): DateTime = datetime

    public companion object : SimpleAsn1Readable<X509GeneralizedTime>, SimpleAsn1Writable<X509GeneralizedTime> {
        override val TAG: Tag = Tag.primitive(0x18u)

        public fun new(dt: DateTime): ParseResult<X509GeneralizedTime> = Result.Ok(X509GeneralizedTime(dt))

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<X509GeneralizedTime> {
            val cursor = ByteCursor(data)
            val year =
                when (val res = read4Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val month =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val day =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val hour =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val minute =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val second =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            when (val res = readTzAndFinish(cursor)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            val dt =
                when (val res = DateTime.new(year, month, day, hour, minute, second)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return new(dt)
        }

        override fun writeData(
            value: X509GeneralizedTime,
            dest: WriteBuf,
        ): WriteUnitResult {
            val dt = value.asDatetime()
            val parts =
                listOf(
                    pushFourDigits(dest, dt.year()),
                    pushTwoDigits(dest, dt.month()),
                    pushTwoDigits(dest, dt.day()),
                    pushTwoDigits(dest, dt.hour()),
                    pushTwoDigits(dest, dt.minute()),
                    pushTwoDigits(dest, dt.second()),
                    dest.pushByte('Z'.code.toUByte()),
                )
            for (res in parts) {
                if (res is Result.Err) return Result.Err(res.errValue())
            }
            return Result.Ok(Unit)
        }

        override fun dataLength(value: X509GeneralizedTime): Int = 15
    }
}

public typealias Asn1X509GeneralizedTime = X509GeneralizedTime.Companion

private fun pow10UInt(exp: Int): UInt {
    var result = 1u
    for (i in 0 until exp) {
        result *= 10u
    }
    return result
}

private fun formatNanosecondsFraction(nanoseconds: UInt): String {
    val padded = nanoseconds.toString().padStart(9, '0')
    return padded.trimEnd('0')
}

private fun readFractionalTime(cursor: ByteCursor): ParseResult<UInt?> {
    if (cursor.bytes.firstOrNull() != '.'.code.toUByte()) {
        return Result.Ok(null)
    }
    cursor.bytes = cursor.bytes.subList(1, cursor.bytes.size)
    var fraction = 0u
    var digits = 0
    for (b in cursor.bytes.take(9)) {
        if (!isAsciiDigitByte(b)) {
            if (digits == 0) {
                return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
            }
            break
        }
        fraction = fraction * 10u + (b.toInt() - '0'.code).toUInt()
        digits += 1
    }
    if (digits == 0) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    cursor.bytes = cursor.bytes.subList(digits, cursor.bytes.size)
    // Trailing zeros are forbidden in DER fractional seconds.
    if (fraction % 10u == 0u) {
        return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
    }
    val nanoseconds = fraction * pow10UInt(9 - digits)
    return Result.Ok(nanoseconds)
}

/**
 * Used for parsing and writing ASN.1 `GENERALIZED TIME` values,
 * including values with fractional seconds of up to nanosecond precision.
 */
public data class GeneralizedTime(
    private val datetime: DateTime,
    private val nanoseconds: UInt?,
) : Comparable<GeneralizedTime> {
    public fun asDatetime(): DateTime = datetime

    public fun nanoseconds(): UInt? = nanoseconds

    override fun compareTo(other: GeneralizedTime): Int {
        val cmp = datetime.compareTo(other.datetime)
        if (cmp != 0) return cmp
        val a = nanoseconds ?: 0u
        val b = other.nanoseconds ?: 0u
        return a.compareTo(b)
    }

    public companion object : SimpleAsn1Readable<GeneralizedTime>, SimpleAsn1Writable<GeneralizedTime> {
        override val TAG: Tag = Tag.primitive(0x18u)

        public fun new(
            dt: DateTime,
            nanoseconds: UInt?,
        ): ParseResult<GeneralizedTime> {
            if (nanoseconds != null && (nanoseconds < 1u || nanoseconds >= 1_000_000_000u)) {
                return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
            }
            return Result.Ok(GeneralizedTime(dt, nanoseconds))
        }

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<GeneralizedTime> {
            val cursor = ByteCursor(data)
            val year =
                when (val res = read4Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val month =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val day =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val hour =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val minute =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val second =
                when (val res = read2Digits(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            val nanos =
                when (val res = readFractionalTime(cursor)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            when (val res = readTzAndFinish(cursor)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            val dt =
                when (val res = DateTime.new(year, month, day, hour, minute, second)) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return new(dt, nanos)
        }

        override fun writeData(
            value: GeneralizedTime,
            dest: WriteBuf,
        ): WriteUnitResult {
            val dt = value.asDatetime()
            val baseParts =
                listOf(
                    pushFourDigits(dest, dt.year()),
                    pushTwoDigits(dest, dt.month()),
                    pushTwoDigits(dest, dt.day()),
                    pushTwoDigits(dest, dt.hour()),
                    pushTwoDigits(dest, dt.minute()),
                    pushTwoDigits(dest, dt.second()),
                )
            for (res in baseParts) {
                if (res is Result.Err) return Result.Err(res.errValue())
            }
            val nanos = value.nanoseconds
            if (nanos != null) {
                when (val res = dest.pushByte('.'.code.toUByte())) {
                    is Result.Ok -> Unit
                    is Result.Err -> return Result.Err(res.errValue())
                }
                when (val res = dest.pushBytes(formatNanosecondsFraction(nanos).encodeToByteArray())) {
                    is Result.Ok -> Unit
                    is Result.Err -> return Result.Err(res.errValue())
                }
            }
            return dest.pushByte('Z'.code.toUByte())
        }

        override fun dataLength(value: GeneralizedTime): Int {
            val nanos = value.nanoseconds ?: return 15
            return 16 + formatNanosecondsFraction(nanos).length
        }
    }
}

public typealias Asn1GeneralizedTime = GeneralizedTime.Companion

/**
 * An ASN.1 `ENUMERATED` value.
 */
public data class Enumerated(
    private val value: UInt,
) {
    public fun value(): UInt = value

    public companion object : SimpleAsn1Readable<Enumerated>, SimpleAsn1Writable<Enumerated> {
        override val TAG: Tag = Tag.primitive(0x0au)

        public fun new(v: UInt): Enumerated = Enumerated(v)

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<Enumerated> = Asn1U32.parseData(data, depth).map { new(it) }

        override fun writeData(
            value: Enumerated,
            dest: WriteBuf,
        ): WriteUnitResult = Asn1U32.writeData(value.value(), dest)

        override fun dataLength(value: Enumerated): Int = Asn1U32.dataLength(value.value())
    }
}

public typealias Asn1Enumerated = Enumerated.Companion

/**
 * Codec adapter for ASN.1 `OPTIONAL` values (`T?`).
 */
public class Asn1Optional<T>(
    private val readable: Asn1Readable<T>?,
    private val writable: Asn1Writable<T>?,
) : Asn1Readable<T?>,
    Asn1Writable<T?> {
    override fun parse(parser: Parser): ParseResult<T?> {
        val codec = checkNotNull(readable) { "Asn1Optional has no readable codec" }
        val tag = parser.peekTag()
        return if (tag != null && canParse(tag)) {
            when (val res = parser.readElement(codec)) {
                is Result.Ok -> Result.Ok(res.okValue())
                is Result.Err -> Result.Err(res.errValue())
            }
        } else {
            Result.Ok(null)
        }
    }

    override fun canParse(tag: Tag): Boolean {
        val codec = checkNotNull(readable) { "Asn1Optional has no readable codec" }
        return codec.canParse(tag)
    }

    override fun write(
        value: T?,
        dest: Writer,
    ): WriteUnitResult {
        val codec = checkNotNull(writable) { "Asn1Optional has no writable codec" }
        return if (value != null) {
            dest.writeElement(value, codec)
        } else {
            Result.Ok(Unit)
        }
    }

    override fun encodedLength(value: T?): Int? {
        val codec = checkNotNull(writable) { "Asn1Optional has no writable codec" }
        return if (value != null) codec.encodedLength(value) else 0
    }

    public companion object {
        public fun <T, C> of(codec: C): Asn1Optional<T> where C : Asn1Readable<T>, C : Asn1Writable<T> =
            Asn1Optional(codec, codec)

        public fun <T> readable(codec: Asn1Readable<T>): Asn1Optional<T> = Asn1Optional(codec, null)

        public fun <T> writable(codec: Asn1Writable<T>): Asn1Optional<T> = Asn1Optional(null, codec)
    }
}

public sealed class Choice1<out T1> {
    public data class ChoiceA<T1>(
        public val value: T1,
    ) : Choice1<T1>()
}

public class Asn1Choice1<T1>(
    private val readable1: Asn1Readable<T1>?,
    private val writable1: Asn1Writable<T1>?,
) : Asn1Readable<Choice1<T1>>,
    Asn1Writable<Choice1<T1>> {
    override fun parse(parser: Parser): ParseResult<Choice1<T1>> {
        val r1 = checkNotNull(readable1)
        val tlv =
            when (val res = parser.readTlv()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        if (r1.canParse(tlv.tag())) {
            val value =
                when (val res = parseAtDepth(tlv.fullData(), parser.depth()) { p -> p.readElement(r1) }) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return Result.Ok(Choice1.ChoiceA(value))
        }
        return Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = tlv.tag())))
    }

    override fun canParse(tag: Tag): Boolean = checkNotNull(readable1).canParse(tag)

    override fun write(
        value: Choice1<T1>,
        dest: Writer,
    ): WriteUnitResult {
        val w1 = checkNotNull(writable1)
        return when (value) {
            is Choice1.ChoiceA -> dest.writeElement(value.value, w1)
        }
    }

    override fun encodedLength(value: Choice1<T1>): Int? {
        val w1 = checkNotNull(writable1)
        return when (value) {
            is Choice1.ChoiceA -> w1.encodedLength(value.value)
        }
    }

    public companion object {
        public fun <T1, C1> of(c1: C1): Asn1Choice1<T1> where C1 : Asn1Readable<T1>, C1 : Asn1Writable<T1> =
            Asn1Choice1(c1, c1)

        public fun <T1> readable(c1: Asn1Readable<T1>): Asn1Choice1<T1> = Asn1Choice1(c1, null)

        public fun <T1> writable(c1: Asn1Writable<T1>): Asn1Choice1<T1> = Asn1Choice1(null, c1)
    }
}

public sealed class Choice2<out T1, out T2> {
    public data class ChoiceA<T1, T2>(
        public val value: T1,
    ) : Choice2<T1, T2>()

    public data class ChoiceB<T1, T2>(
        public val value: T2,
    ) : Choice2<T1, T2>()
}

public class Asn1Choice2<T1, T2>(
    private val readable1: Asn1Readable<T1>?,
    private val readable2: Asn1Readable<T2>?,
    private val writable1: Asn1Writable<T1>?,
    private val writable2: Asn1Writable<T2>?,
) : Asn1Readable<Choice2<T1, T2>>,
    Asn1Writable<Choice2<T1, T2>> {
    override fun parse(parser: Parser): ParseResult<Choice2<T1, T2>> {
        val r1 = checkNotNull(readable1)
        val r2 = checkNotNull(readable2)
        val tlv =
            when (val res = parser.readTlv()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        if (r1.canParse(tlv.tag())) {
            val v1 =
                when (val res = parseAtDepth(tlv.fullData(), parser.depth()) { p -> p.readElement(r1) }) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return Result.Ok(Choice2.ChoiceA(v1))
        }
        if (r2.canParse(tlv.tag())) {
            val v2 =
                when (val res = parseAtDepth(tlv.fullData(), parser.depth()) { p -> p.readElement(r2) }) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return Result.Ok(Choice2.ChoiceB(v2))
        }
        return Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = tlv.tag())))
    }

    override fun canParse(tag: Tag): Boolean =
        checkNotNull(readable1).canParse(tag) || checkNotNull(readable2).canParse(tag)

    override fun write(
        value: Choice2<T1, T2>,
        dest: Writer,
    ): WriteUnitResult =
        when (value) {
            is Choice2.ChoiceA -> dest.writeElement(value.value, checkNotNull(writable1))
            is Choice2.ChoiceB -> dest.writeElement(value.value, checkNotNull(writable2))
        }

    override fun encodedLength(value: Choice2<T1, T2>): Int? =
        when (value) {
            is Choice2.ChoiceA -> checkNotNull(writable1).encodedLength(value.value)
            is Choice2.ChoiceB -> checkNotNull(writable2).encodedLength(value.value)
        }

    public companion object {
        public fun <T1, T2, C1, C2> of(
            c1: C1,
            c2: C2,
        ): Asn1Choice2<T1, T2>
            where C1 : Asn1Readable<T1>, C1 : Asn1Writable<T1>,
                  C2 : Asn1Readable<T2>, C2 : Asn1Writable<T2> =
            Asn1Choice2(c1, c2, c1, c2)

        public fun <T1, T2> readable(
            c1: Asn1Readable<T1>,
            c2: Asn1Readable<T2>,
        ): Asn1Choice2<T1, T2> = Asn1Choice2(c1, c2, null, null)

        public fun <T1, T2> writable(
            c1: Asn1Writable<T1>,
            c2: Asn1Writable<T2>,
        ): Asn1Choice2<T1, T2> = Asn1Choice2(null, null, c1, c2)
    }
}

public sealed class Choice3<out T1, out T2, out T3> {
    public data class ChoiceA<T1, T2, T3>(
        public val value: T1,
    ) : Choice3<T1, T2, T3>()

    public data class ChoiceB<T1, T2, T3>(
        public val value: T2,
    ) : Choice3<T1, T2, T3>()

    public data class ChoiceC<T1, T2, T3>(
        public val value: T3,
    ) : Choice3<T1, T2, T3>()
}

public class Asn1Choice3<T1, T2, T3>(
    private val readable1: Asn1Readable<T1>?,
    private val readable2: Asn1Readable<T2>?,
    private val readable3: Asn1Readable<T3>?,
    private val writable1: Asn1Writable<T1>?,
    private val writable2: Asn1Writable<T2>?,
    private val writable3: Asn1Writable<T3>?,
) : Asn1Readable<Choice3<T1, T2, T3>>,
    Asn1Writable<Choice3<T1, T2, T3>> {
    override fun parse(parser: Parser): ParseResult<Choice3<T1, T2, T3>> {
        val r1 = checkNotNull(readable1)
        val r2 = checkNotNull(readable2)
        val r3 = checkNotNull(readable3)
        val tlv =
            when (val res = parser.readTlv()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        if (r1.canParse(tlv.tag())) {
            val v1 =
                when (val res = parseAtDepth(tlv.fullData(), parser.depth()) { p -> p.readElement(r1) }) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return Result.Ok(Choice3.ChoiceA(v1))
        }
        if (r2.canParse(tlv.tag())) {
            val v2 =
                when (val res = parseAtDepth(tlv.fullData(), parser.depth()) { p -> p.readElement(r2) }) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return Result.Ok(Choice3.ChoiceB(v2))
        }
        if (r3.canParse(tlv.tag())) {
            val v3 =
                when (val res = parseAtDepth(tlv.fullData(), parser.depth()) { p -> p.readElement(r3) }) {
                    is Result.Ok -> res.okValue()
                    is Result.Err -> return Result.Err(res.errValue())
                }
            return Result.Ok(Choice3.ChoiceC(v3))
        }
        return Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = tlv.tag())))
    }

    override fun canParse(tag: Tag): Boolean =
        checkNotNull(readable1).canParse(tag) ||
            checkNotNull(readable2).canParse(tag) ||
            checkNotNull(readable3).canParse(tag)

    override fun write(
        value: Choice3<T1, T2, T3>,
        dest: Writer,
    ): WriteUnitResult =
        when (value) {
            is Choice3.ChoiceA -> dest.writeElement(value.value, checkNotNull(writable1))
            is Choice3.ChoiceB -> dest.writeElement(value.value, checkNotNull(writable2))
            is Choice3.ChoiceC -> dest.writeElement(value.value, checkNotNull(writable3))
        }

    override fun encodedLength(value: Choice3<T1, T2, T3>): Int? =
        when (value) {
            is Choice3.ChoiceA -> checkNotNull(writable1).encodedLength(value.value)
            is Choice3.ChoiceB -> checkNotNull(writable2).encodedLength(value.value)
            is Choice3.ChoiceC -> checkNotNull(writable3).encodedLength(value.value)
        }

    public companion object {
        public fun <T1, T2, T3, C1, C2, C3> of(
            c1: C1,
            c2: C2,
            c3: C3,
        ): Asn1Choice3<T1, T2, T3>
            where C1 : Asn1Readable<T1>, C1 : Asn1Writable<T1>,
                  C2 : Asn1Readable<T2>, C2 : Asn1Writable<T2>,
                  C3 : Asn1Readable<T3>, C3 : Asn1Writable<T3> =
            Asn1Choice3(c1, c2, c3, c1, c2, c3)

        public fun <T1, T2, T3> readable(
            c1: Asn1Readable<T1>,
            c2: Asn1Readable<T2>,
            c3: Asn1Readable<T3>,
        ): Asn1Choice3<T1, T2, T3> = Asn1Choice3(c1, c2, c3, null, null, null)

        public fun <T1, T2, T3> writable(
            c1: Asn1Writable<T1>,
            c2: Asn1Writable<T2>,
            c3: Asn1Writable<T3>,
        ): Asn1Choice3<T1, T2, T3> = Asn1Choice3(null, null, null, c1, c2, c3)
    }
}

/**
 * Represents an ASN.1 `SEQUENCE`.
 */
public data class Sequence(
    private val data: List<UByte>,
) {
    public fun <T> parse(f: (Parser) -> ParseResult<T>): ParseResult<T> = parse(data, f)

    public companion object : SimpleAsn1Readable<Sequence>, SimpleAsn1Writable<Sequence> {
        override val TAG: Tag = Tag.constructed(0x10u)

        public fun new(data: List<UByte>): Sequence = Sequence(data)

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<Sequence> = Result.Ok(new(data))

        override fun writeData(
            value: Sequence,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.data)

        override fun dataLength(value: Sequence): Int = value.data.size
    }
}

public typealias Asn1Sequence = Sequence.Companion

/**
 * Writes an ASN.1 `SEQUENCE` using a callback that writes the inner elements.
 */
public class SequenceWriter(
    private val f: (Writer) -> WriteUnitResult,
) {
    public companion object : SimpleAsn1Writable<SequenceWriter> {
        override val TAG: Tag = Tag.constructed(0x10u)

        public fun new(f: (Writer) -> WriteUnitResult): SequenceWriter = SequenceWriter(f)

        override fun writeData(
            value: SequenceWriter,
            dest: WriteBuf,
        ): WriteUnitResult = value.f(Writer.new(dest))

        override fun dataLength(value: SequenceWriter): Int? = null
    }
}

public typealias Asn1SequenceWriter = SequenceWriter.Companion

/**
 * Represents an ASN.1 `SEQUENCE OF`.
 */
public class SequenceOf<T> internal constructor(
    private val parser: Parser,
    private var length: Int,
    private val codec: Asn1Readable<T>,
) : Iterator<T> {
    public fun len(): Int = length

    public fun isEmpty(): Boolean = length == 0

    public fun clone(): SequenceOf<T> = SequenceOf(parser.cloneInternal(), length, codec)

    public fun toList(): List<T> {
        val copy = clone()
        val out = mutableListOf<T>()
        while (copy.hasNext()) {
            out.add(copy.next())
        }
        return out
    }

    override fun hasNext(): Boolean = !parser.isEmpty()

    public fun nextOrNull(): T? {
        if (parser.isEmpty()) {
            return null
        }
        length -= 1
        return parser.readElement(codec).expect("Should always succeed")
    }

    override fun next(): T {
        if (parser.isEmpty()) {
            throw NoSuchElementException("SequenceOf has no more elements")
        }
        length -= 1
        return parser.readElement(codec).expect("Should always succeed")
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SequenceOf<*>) return false
        val it1 = clone()
        val it2 = other.clone()
        while (it1.hasNext() && it2.hasNext()) {
            if (it1.next() != it2.next()) return false
        }
        return !it1.hasNext() && !it2.hasNext()
    }

    override fun hashCode(): Int {
        var result = 1
        val it = clone()
        while (it.hasNext()) {
            val v = it.next()
            result = 31 * result + (v?.hashCode() ?: 0)
        }
        return result
    }

    public companion object {
        public fun <T> new(
            data: List<UByte>,
            depth: Depth,
            codec: Asn1Readable<T>,
            minLen: Int = 0,
            maxLen: Int = Int.MAX_VALUE,
        ): ParseResult<SequenceOf<T>> {
            val parseRes =
                parseNested(data, depth) { p ->
                    val saved = p.cloneInternal()
                    var i = 0
                    while (!p.isEmpty()) {
                        when (val elRes = p.readElement(codec).mapErr { e -> e.addLocation(ParseLocation.Index(i)) }) {
                            is Result.Ok -> Unit
                            is Result.Err -> return@parseNested Result.Err(elRes.errValue())
                        }
                        i += 1
                    }
                    Result.Ok(Pair(i, saved))
                }
            val pair =
                when (parseRes) {
                    is Result.Ok -> parseRes.okValue()
                    is Result.Err -> return Result.Err(parseRes.errValue())
                }
            val len = pair.first
            if (len < minLen || len > maxLen) {
                return Result.Err(ParseError.new(ParseErrorKind.InvalidSize(min = minLen, max = maxLen, actual = len)))
            }
            return Result.Ok(SequenceOf(pair.second, len, codec))
        }
    }
}

public class Asn1SequenceOf<T>(
    private val readable: Asn1Readable<T>?,
    private val writable: Asn1Writable<T>?,
    private val minLen: Int = 0,
    private val maxLen: Int = Int.MAX_VALUE,
) : SimpleAsn1Readable<SequenceOf<T>>,
    SimpleAsn1Writable<SequenceOf<T>> {
    override val TAG: Tag = Tag.constructed(0x10u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<SequenceOf<T>> {
        val r = checkNotNull(readable) { "Asn1SequenceOf has no readable codec" }
        return SequenceOf.new(data, depth, r, minLen, maxLen)
    }

    override fun writeData(
        value: SequenceOf<T>,
        dest: WriteBuf,
    ): WriteUnitResult {
        val w = checkNotNull(writable) { "Asn1SequenceOf has no writable codec" }
        val writer = Writer.new(dest)
        val iter = value.clone()
        while (iter.hasNext()) {
            when (val res = writer.writeElement(iter.next(), w)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
        }
        return Result.Ok(Unit)
    }

    override fun dataLength(value: SequenceOf<T>): Int? {
        val w = checkNotNull(writable) { "Asn1SequenceOf has no writable codec" }
        var sum = 0
        val iter = value.clone()
        while (iter.hasNext()) {
            val len = w.encodedLength(iter.next()) ?: return null
            sum += len
        }
        return sum
    }

    public companion object {
        public fun <T, C> of(
            codec: C,
            minLen: Int = 0,
            maxLen: Int = Int.MAX_VALUE,
        ): Asn1SequenceOf<T> where C : Asn1Readable<T>, C : Asn1Writable<T> =
            Asn1SequenceOf(codec, codec, minLen, maxLen)

        public fun <T> readable(
            codec: Asn1Readable<T>,
            minLen: Int = 0,
            maxLen: Int = Int.MAX_VALUE,
        ): Asn1SequenceOf<T> = Asn1SequenceOf(codec, null, minLen, maxLen)

        public fun <T> writable(codec: Asn1Writable<T>): Asn1SequenceOf<T> = Asn1SequenceOf(null, codec)
    }
}

/**
 * Writes a `SEQUENCE OF` ASN.1 structure from a list of [T].
 */
public data class SequenceOfWriter<T>(
    private val vals: List<T>,
) {
    public fun values(): List<T> = vals

    public companion object {
        public fun <T> new(vals: List<T>): SequenceOfWriter<T> = SequenceOfWriter(vals)
    }
}

public class Asn1SequenceOfWriter<T>(
    private val elementCodec: Asn1Writable<T>,
) : SimpleAsn1Writable<SequenceOfWriter<T>> {
    override val TAG: Tag = Tag.constructed(0x10u)

    override fun writeData(
        value: SequenceOfWriter<T>,
        dest: WriteBuf,
    ): WriteUnitResult {
        val w = Writer.new(dest)
        for (el in value.values()) {
            when (val res = w.writeElement(el, elementCodec)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
        }
        return Result.Ok(Unit)
    }

    override fun dataLength(value: SequenceOfWriter<T>): Int? {
        var sum = 0
        for (el in value.values()) {
            val len = elementCodec.encodedLength(el) ?: return null
            sum += len
        }
        return sum
    }
}

private fun compareUnsignedByteLists(
    a: List<UByte>,
    b: List<UByte>,
): Int {
    val minSize = minOf(a.size, b.size)
    for (i in 0 until minSize) {
        val cmp = a[i].compareTo(b[i])
        if (cmp != 0) return cmp
    }
    return a.size.compareTo(b.size)
}

internal fun validateSetOrdering(
    p: Parser,
    perElement: (Tlv, Int) -> ParseResult<Unit>,
): ParseResult<Unit> {
    var lastElement: Tlv? = null
    var i = 0
    while (!p.isEmpty()) {
        val el =
            when (val res = p.readTlv().mapErr { e -> e.addLocation(ParseLocation.Index(i)) }) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        val prev = lastElement
        if (prev != null && compareUnsignedByteLists(el.fullData(), prev.fullData()) < 0) {
            return Result.Err(
                ParseError
                    .new(ParseErrorKind.InvalidSetOrdering)
                    .addLocation(ParseLocation.Index(i)),
            )
        }
        lastElement = el
        when (val res = perElement(el, i)) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(res.errValue())
        }
        i += 1
    }
    return Result.Ok(Unit)
}

/**
 * Represents an ASN.1 `SET`.
 */
public data class Set(
    private val data: List<UByte>,
) {
    public fun <T> parse(f: (Parser) -> ParseResult<T>): ParseResult<T> = parse(data, f)

    public companion object : SimpleAsn1Readable<Set>, SimpleAsn1Writable<Set> {
        override val TAG: Tag = Tag.constructed(0x11u)

        public fun new(data: List<UByte>): Set = Set(data)

        override fun parseData(
            data: List<UByte>,
            depth: Depth,
        ): ParseResult<Set> {
            when (val res = parse(data) { p -> validateSetOrdering(p) { _, _ -> Result.Ok(Unit) } }) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            return Result.Ok(new(data))
        }

        override fun writeData(
            value: Set,
            dest: WriteBuf,
        ): WriteUnitResult = dest.pushSlice(value.data)

        override fun dataLength(value: Set): Int = value.data.size
    }
}

public typealias Asn1Set = Set.Companion

/**
 * Writes an ASN.1 `SET` using a callback that checks DER element ordering.
 */
public class SetWriter(
    private val f: (SetElementWriter) -> WriteUnitResult,
) {
    public companion object : SimpleAsn1Writable<SetWriter> {
        override val TAG: Tag = Tag.constructed(0x11u)

        public fun new(f: (SetElementWriter) -> WriteUnitResult): SetWriter = SetWriter(f)

        override fun writeData(
            value: SetWriter,
            dest: WriteBuf,
        ): WriteUnitResult = value.f(SetElementWriter.new(dest))

        override fun dataLength(value: SetWriter): Int? = null
    }
}

public typealias Asn1SetWriter = SetWriter.Companion

/**
 * A writer for SET elements that checks DER ordering on each element written.
 */
public class SetElementWriter private constructor(
    private val writer: Writer,
    private var prevStart: Int?,
) {
    public fun <T> writeElement(
        value: T,
        codec: Asn1Writable<T>,
    ): WriteUnitResult {
        val start = writer.buf.len()
        when (val res = writer.writeElement(value, codec)) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(res.errValue())
        }
        val end = writer.buf.len()

        // Nothing was written (e.g. Option::None), skip ordering check.
        if (start == end) {
            return Result.Ok(Unit)
        }

        val prevIdx = prevStart
        if (prevIdx != null) {
            val slice = writer.buf.asSlice()
            val prev = slice.subList(prevIdx, start)
            val curr = slice.subList(start, end)
            if (compareUnsignedByteLists(curr, prev) < 0) {
                return Result.Err(WriteError.InvalidSetOrdering)
            }
        }

        prevStart = start
        return Result.Ok(Unit)
    }

    public companion object {
        public fun new(buf: WriteBuf): SetElementWriter = SetElementWriter(Writer.new(buf), null)
    }
}

/**
 * Represents an ASN.1 `SET OF`.
 */
public class SetOf<T> internal constructor(
    private val parser: Parser,
    private val codec: Asn1Readable<T>,
) : Iterator<T> {
    public fun clone(): SetOf<T> = SetOf(parser.cloneInternal(), codec)

    public fun toList(): List<T> {
        val copy = clone()
        val out = mutableListOf<T>()
        while (copy.hasNext()) {
            out.add(copy.next())
        }
        return out
    }

    override fun hasNext(): Boolean = !parser.isEmpty()

    public fun nextOrNull(): T? {
        if (parser.isEmpty()) {
            return null
        }
        return parser.readElement(codec).expect("Should always succeed")
    }

    override fun next(): T {
        if (parser.isEmpty()) {
            throw NoSuchElementException("SetOf has no more elements")
        }
        return parser.readElement(codec).expect("Should always succeed")
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SetOf<*>) return false
        val it1 = clone()
        val it2 = other.clone()
        while (it1.hasNext() && it2.hasNext()) {
            if (it1.next() != it2.next()) return false
        }
        return !it1.hasNext() && !it2.hasNext()
    }

    override fun hashCode(): Int {
        var result = 1
        val it = clone()
        while (it.hasNext()) {
            val v = it.next()
            result = 31 * result + (v?.hashCode() ?: 0)
        }
        return result
    }

    public companion object {
        internal fun <T> new(
            parser: Parser,
            codec: Asn1Readable<T>,
        ): SetOf<T> = SetOf(parser, codec)
    }
}

public class Asn1SetOf<T>(
    private val readable: Asn1Readable<T>?,
    private val writable: Asn1Writable<T>?,
) : SimpleAsn1Readable<SetOf<T>>,
    SimpleAsn1Writable<SetOf<T>> {
    override val TAG: Tag = Tag.constructed(0x11u)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<SetOf<T>> {
        val r = checkNotNull(readable) { "Asn1SetOf has no readable codec" }
        val savedParser =
            when (
                val res =
                    parseNested(data, depth) { p ->
                        val saved = p.cloneInternal()
                        val d = p.depth()
                        when (
                            val ordRes =
                                validateSetOrdering(p) { el, i ->
                                    when (
                                        val elRes =
                                            parseAtDepth(el.fullData(), d) { innerP -> innerP.readElement(r) }
                                                .mapErr { e -> e.addLocation(ParseLocation.Index(i)) }
                                    ) {
                                        is Result.Ok -> Result.Ok(Unit)
                                        is Result.Err -> Result.Err(elRes.errValue())
                                    }
                                }
                        ) {
                            is Result.Ok -> Result.Ok(saved)
                            is Result.Err -> Result.Err(ordRes.errValue())
                        }
                    }
            ) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        return Result.Ok(SetOf.new(savedParser, r))
    }

    override fun writeData(
        value: SetOf<T>,
        dest: WriteBuf,
    ): WriteUnitResult {
        val w = checkNotNull(writable) { "Asn1SetOf has no writable codec" }
        val writer = Writer.new(dest)
        val iter = value.clone()
        while (iter.hasNext()) {
            when (val res = writer.writeElement(iter.next(), w)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
        }
        return Result.Ok(Unit)
    }

    override fun dataLength(value: SetOf<T>): Int? {
        val w = checkNotNull(writable) { "Asn1SetOf has no writable codec" }
        var sum = 0
        val iter = value.clone()
        while (iter.hasNext()) {
            val len = w.encodedLength(iter.next()) ?: return null
            sum += len
        }
        return sum
    }

    public companion object {
        public fun <T, C> of(codec: C): Asn1SetOf<T> where C : Asn1Readable<T>, C : Asn1Writable<T> =
            Asn1SetOf(codec, codec)

        public fun <T> readable(codec: Asn1Readable<T>): Asn1SetOf<T> = Asn1SetOf(codec, null)

        public fun <T> writable(codec: Asn1Writable<T>): Asn1SetOf<T> = Asn1SetOf(null, codec)
    }
}

/**
 * Writes an ASN.1 `SET OF` whose contents is a list of [T], sorted in DER order.
 */
public data class SetOfWriter<T>(
    private val vals: List<T>,
) {
    public fun values(): List<T> = vals

    public companion object {
        public fun <T> new(vals: List<T>): SetOfWriter<T> = SetOfWriter(vals)
    }
}

public class Asn1SetOfWriter<T>(
    private val elementCodec: Asn1Writable<T>,
) : SimpleAsn1Writable<SetOfWriter<T>> {
    override val TAG: Tag = Tag.constructed(0x11u)

    override fun writeData(
        value: SetOfWriter<T>,
        dest: WriteBuf,
    ): WriteUnitResult {
        val vals = value.values()
        if (vals.isEmpty()) {
            return Result.Ok(Unit)
        } else if (vals.size == 1) {
            return Writer.new(dest).writeElement(vals[0], elementCodec)
        }

        val scratch = WriteBuf.new()
        val w = Writer.new(scratch)
        val spans = mutableListOf<IntRange>()
        var pos = 0
        for (el in vals) {
            when (val res = w.writeElement(el, elementCodec)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            val end = scratch.len()
            spans.add(pos until end)
            pos = end
        }

        val dataSlice = scratch.asSlice()
        spans.sortWith { a, b ->
            compareUnsignedByteLists(
                dataSlice.subList(a.first, a.last + 1),
                dataSlice.subList(b.first, b.last + 1),
            )
        }
        for (span in spans) {
            when (val res = dest.pushSlice(dataSlice.subList(span.first, span.last + 1))) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
        }
        return Result.Ok(Unit)
    }

    override fun dataLength(value: SetOfWriter<T>): Int? {
        var sum = 0
        for (el in value.values()) {
            val len = elementCodec.encodedLength(el) ?: return null
            sum += len
        }
        return sum
    }
}

/**
 * Wraps an ASN.1 value whose tag is `IMPLICIT`.
 */
public data class Implicit<T>(
    private val inner: T,
) {
    public fun asInner(): T = inner

    public fun intoInner(): T = inner

    public companion object {
        public fun <T> new(v: T): Implicit<T> = Implicit(v)
    }
}

public class Asn1Implicit<T>(
    tag: UInt,
    private val readable: SimpleAsn1Readable<T>?,
    private val writable: SimpleAsn1Writable<T>?,
) : SimpleAsn1Readable<Implicit<T>>,
    SimpleAsn1Writable<Implicit<T>> {
    override val TAG: Tag =
        implicitTag(
            tag,
            readable?.TAG ?: writable?.TAG ?: error("Asn1Implicit requires at least one codec"),
        )

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Implicit<T>> {
        val r = checkNotNull(readable) { "Asn1Implicit has no readable codec" }
        return r.parseData(data, depth).map { Implicit.new(it) }
    }

    override fun writeData(
        value: Implicit<T>,
        dest: WriteBuf,
    ): WriteUnitResult {
        val w = checkNotNull(writable) { "Asn1Implicit has no writable codec" }
        return w.writeData(value.asInner(), dest)
    }

    override fun dataLength(value: Implicit<T>): Int? {
        val w = checkNotNull(writable) { "Asn1Implicit has no writable codec" }
        return w.dataLength(value.asInner())
    }

    public companion object {
        public fun <T, C> of(
            tag: UInt,
            codec: C,
        ): Asn1Implicit<T> where C : SimpleAsn1Readable<T>, C : SimpleAsn1Writable<T> =
            Asn1Implicit(tag, codec, codec)

        public fun <T> readable(
            tag: UInt,
            codec: SimpleAsn1Readable<T>,
        ): Asn1Implicit<T> = Asn1Implicit(tag, codec, null)

        public fun <T> writable(
            tag: UInt,
            codec: SimpleAsn1Writable<T>,
        ): Asn1Implicit<T> = Asn1Implicit(tag, null, codec)
    }
}

/**
 * Wraps an ASN.1 value whose tag is `EXPLICIT`.
 */
public data class Explicit<T>(
    private val inner: T,
) {
    public fun asInner(): T = inner

    public fun intoInner(): T = inner

    public companion object {
        public fun <T> new(v: T): Explicit<T> = Explicit(v)
    }
}

public class Asn1Explicit<T>(
    private val tag: UInt,
    private val readable: Asn1Readable<T>?,
    private val writable: Asn1Writable<T>?,
) : SimpleAsn1Readable<Explicit<T>>,
    SimpleAsn1Writable<Explicit<T>> {
    override val TAG: Tag = explicitTag(tag)

    override fun parseData(
        data: List<UByte>,
        depth: Depth,
    ): ParseResult<Explicit<T>> {
        val r = checkNotNull(readable) { "Asn1Explicit has no readable codec" }
        val decoded =
            when (val res = parseNested(data, depth) { p -> p.readElement(r) }) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        return Result.Ok(Explicit.new(decoded))
    }

    override fun writeData(
        value: Explicit<T>,
        dest: WriteBuf,
    ): WriteUnitResult {
        val w = checkNotNull(writable) { "Asn1Explicit has no writable codec" }
        return Writer.new(dest).writeElement(value.asInner(), w)
    }

    override fun dataLength(value: Explicit<T>): Int? {
        val w = checkNotNull(writable) { "Asn1Explicit has no writable codec" }
        return w.encodedLength(value.asInner())
    }

    public companion object {
        public fun <T, C> of(
            tag: UInt,
            codec: C,
        ): Asn1Explicit<T> where C : Asn1Readable<T>, C : Asn1Writable<T> =
            Asn1Explicit(tag, codec, codec)

        public fun <T> readable(
            tag: UInt,
            codec: Asn1Readable<T>,
        ): Asn1Explicit<T> = Asn1Explicit(tag, codec, null)

        public fun <T> writable(
            tag: UInt,
            codec: Asn1Writable<T>,
        ): Asn1Explicit<T> = Asn1Explicit(tag, null, codec)
    }
}

public class Asn1DefinedByExplicit<TItem, SelfType>(
    private val tag: UInt,
    private val readable: Asn1DefinedByReadable<TItem, SelfType>?,
    private val writable: Asn1DefinedByWritable<TItem, SelfType>?,
) : Asn1DefinedByReadable<TItem, Explicit<SelfType>>,
    Asn1DefinedByWritable<TItem, Explicit<SelfType>> {
    override fun parse(
        item: TItem,
        parser: Parser,
    ): ParseResult<Explicit<SelfType>> {
        val r = checkNotNull(readable) { "Asn1DefinedByExplicit has no readable codec" }
        val explicitTlv =
            when (val res = parser.readElement(Asn1Explicit.readable(tag, Asn1Tlv))) {
                is Result.Ok -> res.okValue().intoInner()
                is Result.Err -> return Result.Err(res.errValue())
            }
        val value =
            when (val res = parseNested(explicitTlv.fullData(), parser.depth()) { p -> r.parse(item, p) }) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        return Result.Ok(Explicit.new(value))
    }

    override fun item(value: Explicit<SelfType>): TItem {
        val w = checkNotNull(writable) { "Asn1DefinedByExplicit has no writable codec" }
        return w.item(value.asInner())
    }

    override fun write(
        value: Explicit<SelfType>,
        dest: Writer,
    ): WriteUnitResult {
        val w = checkNotNull(writable) { "Asn1DefinedByExplicit has no writable codec" }
        val inner = value.asInner()
        return dest.writeTlv(explicitTag(tag), w.encodedLength(inner)) { buf ->
            w.write(inner, Writer.new(buf))
        }
    }

    override fun encodedLength(value: Explicit<SelfType>): Int? {
        val w = checkNotNull(writable) { "Asn1DefinedByExplicit has no writable codec" }
        val innerLen = w.encodedLength(value.asInner()) ?: return null
        return Tlv.fullLength(explicitTag(tag), innerLen)
    }
}

public class DefinedByMarker<T> private constructor() {
    override fun equals(other: Any?): Boolean = other is DefinedByMarker<*>

    override fun hashCode(): Int = 0

    override fun toString(): String = "DefinedByMarker"

    public companion object {
        private val INSTANCE: DefinedByMarker<Any?> = DefinedByMarker()

        @Suppress("UNCHECKED_CAST")
        public fun <T> marker(): DefinedByMarker<T> = INSTANCE as DefinedByMarker<T>
    }
}

public class Asn1DefinedByMarker<T> :
    Asn1Readable<DefinedByMarker<T>>,
    Asn1Writable<DefinedByMarker<T>> {
    override fun parse(parser: Parser): ParseResult<DefinedByMarker<T>> =
        error("parse() should never be called on a DefinedByMarker")

    override fun canParse(tag: Tag): Boolean =
        error("canParse() should never be called on a DefinedByMarker")

    override fun write(
        value: DefinedByMarker<T>,
        dest: Writer,
    ): WriteUnitResult = error("write() should never be called on a DefinedByMarker")

    override fun encodedLength(value: DefinedByMarker<T>): Int? =
        error("encodedLength() should never be called on a DefinedByMarker")
}
