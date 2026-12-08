// port-lint: source parser.rs
package io.github.kotlinmania.asn1.parser

import io.github.kotlinmania.asn1.explicitTag
import io.github.kotlinmania.asn1.implicitTag
import io.github.kotlinmania.asn1.tag.Tag
import io.github.kotlinmania.asn1.types.Asn1Readable
import io.github.kotlinmania.asn1.types.SimpleAsn1Readable
import io.github.kotlinmania.asn1.types.Tlv
import io.github.kotlinmania.rustlang.core.result.Result

public sealed class ParseErrorKind {
    /** Something about the value was invalid. */
    public data object InvalidValue : ParseErrorKind()

    /**
     * Something about the tag was invalid. This refers to a syntax error,
     * not a tag's value being unexpected.
     */
    public data object InvalidTag : ParseErrorKind()

    /**
     * Something about the length was invalid. This can mean either an invalid
     * encoding, or that a TLV was longer than 4GB, which is the maximum
     * length that rust-asn1 supports.
     */
    public data object InvalidLength : ParseErrorKind()

    /**
     * A container's size was invalid. This typically indicates an empty
     * or oversized structure.
     */
    public data class InvalidSize(
        public val min: Int,
        public val max: Int,
        public val actual: Int,
    ) : ParseErrorKind()

    /** An unexpected tag was encountered. */
    public data class UnexpectedTag(
        public val actual: Tag,
    ) : ParseErrorKind()

    /**
     * There was not enough data available to complete parsing. `needed`
     * indicates the amount of data required to advance the parse.
     */
    public data class ShortData(
        public val needed: Int,
    ) : ParseErrorKind()

    /** An internal computation would have overflowed. */
    public data object IntegerOverflow : ParseErrorKind()

    /** There was extraneous data in the input. */
    public data object ExtraData : ParseErrorKind()

    /** Elements of a set were not lexicographically sorted. */
    public data object InvalidSetOrdering : ParseErrorKind()

    /** An OPTIONAL DEFAULT was written with a default value. */
    public data object EncodedDefault : ParseErrorKind()

    /**
     * OID value is longer than the maximum size rust-asn1 can store. This is
     * a limitation of rust-asn1.
     */
    public data object OidTooLong : ParseErrorKind()

    /**
     * A `DEFINED BY` value received a value for which there was no known
     * variant.
     */
    public data object UnknownDefinedBy : ParseErrorKind()

    /** Values were nested more deeply than rust-asn1 allows (64 levels). */
    public data object ExceededMaxDepth : ParseErrorKind()
}

public sealed class ParseLocation {
    public data class Field(
        public val name: String,
    ) : ParseLocation()

    public data class Index(
        public val index: Int,
    ) : ParseLocation()
}

/**
 * `ParseError` are returned when there is an error parsing the ASN.1 data.
 */
public class ParseError(
    private val kind: ParseErrorKind,
    private val parseLocations: MutableList<ParseLocation?> = mutableListOf(null, null, null, null),
    private var parseDepth: Int = 0,
) {
    public fun kind(): ParseErrorKind = kind

    public fun locations(): List<ParseLocation> {
        val out = mutableListOf<ParseLocation>()
        for (i in parseDepth - 1 downTo 0) {
            val loc = parseLocations[i]
            if (loc != null) {
                out.add(loc)
            }
        }
        return out
    }

    public fun addLocation(loc: ParseLocation): ParseError {
        val nextLocations = parseLocations.toMutableList()
        var nextDepth = parseDepth
        if (nextDepth < nextLocations.size) {
            nextLocations[nextDepth] = loc
            nextDepth += 1
        }
        return ParseError(kind, nextLocations, nextDepth)
    }

    public fun display(): String {
        val detail =
            when (kind) {
                ParseErrorKind.InvalidValue -> "invalid value"
                ParseErrorKind.InvalidTag -> "invalid tag"
                ParseErrorKind.InvalidLength -> "invalid length"
                is ParseErrorKind.InvalidSize ->
                    "invalid container size (expected between ${kind.min} and ${kind.max}, got ${kind.actual})"
                is ParseErrorKind.UnexpectedTag ->
                    "unexpected tag (got ${kind.actual})"
                is ParseErrorKind.ShortData ->
                    "short data (needed at least ${kind.needed} additional bytes)"
                ParseErrorKind.IntegerOverflow -> "integer overflow"
                ParseErrorKind.ExtraData -> "extra data"
                ParseErrorKind.InvalidSetOrdering -> "SET value was ordered incorrectly"
                ParseErrorKind.EncodedDefault -> "DEFAULT value was explicitly encoded"
                ParseErrorKind.OidTooLong ->
                    "OBJECT IDENTIFIER was too large to be stored in rust-asn1's buffer"
                ParseErrorKind.UnknownDefinedBy -> "DEFINED BY with unknown value"
                ParseErrorKind.ExceededMaxDepth -> "exceeded maximum nesting depth"
            }
        return "ASN.1 parsing error: $detail"
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParseError) return false
        return kind == other.kind &&
            parseDepth == other.parseDepth &&
            parseLocations == other.parseLocations
    }

    override fun hashCode(): Int {
        var result = kind.hashCode()
        result = 31 * result + parseLocations.hashCode()
        result = 31 * result + parseDepth
        return result
    }

    override fun toString(): String {
        if (parseDepth == 0) {
            return "ParseError { kind: $kind }"
        }
        val formattedLocs =
            locations().joinToString(", ") { loc ->
                when (loc) {
                    is ParseLocation.Field -> "\"${loc.name}\""
                    is ParseLocation.Index -> loc.index.toString()
                }
            }
        return "ParseError { kind: $kind, location: [$formattedLocs] }"
    }

    public companion object {
        public fun new(kind: ParseErrorKind): ParseError = ParseError(kind)
    }
}

// The maximum depth of nested values that will be parsed before returning
// `ParseErrorKind::ExceededMaxDepth`. Each constructed value whose contents
// are parsed (e.g. a `SEQUENCE`, `SET`, or `EXPLICIT` tag) adds one level.
internal const val MAX_PARSE_DEPTH: Int = 64

/**
 * The nesting depth of a value being parsed. Passed to
 * [SimpleAsn1Readable.parseData]; implementations that wrap another type should
 * forward it to that type's `parseData`.
 */
public class Depth internal constructor(
    internal val depth: Int,
) {
    internal fun nested(): ParseResult<Depth> {
        if (depth >= MAX_PARSE_DEPTH) {
            return Result.Err(ParseError.new(ParseErrorKind.ExceededMaxDepth))
        }
        return Result.Ok(Depth(depth + 1))
    }

    override fun equals(other: Any?): Boolean = other is Depth && depth == other.depth

    override fun hashCode(): Int = depth

    override fun toString(): String = "Depth($depth)"

    public companion object {
        public val ROOT: Depth = Depth(0)
    }
}

/**
 * The result of a [parse]. Either a successful value or a [ParseError].
 */
public typealias ParseResult<T> = Result<T, ParseError>

/**
 * Parse takes a sequence of bytes of DER encoded ASN.1 data, constructs a
 * parser, and invokes a callback to read elements from the ASN.1 parser.
 */
public fun <T> parse(
    data: List<UByte>,
    f: (Parser) -> ParseResult<T>,
): ParseResult<T> = parseAtDepth(data, Depth.ROOT, f)

public fun <T, E> parseWithError(
    data: List<UByte>,
    onParseError: (ParseError) -> E,
    f: (Parser) -> Result<T, E>,
): Result<T, E> = parseAtDepthWithError(data, Depth.ROOT, onParseError, f)

/**
 * Like [parse], but for the contents of a value that was read at `depth`.
 */
public fun <T> parseNested(
    data: List<UByte>,
    depth: Depth,
    f: (Parser) -> ParseResult<T>,
): ParseResult<T> {
    val nextDepth =
        when (val res = depth.nested()) {
            is Result.Ok -> res.okValue()
            is Result.Err -> return Result.Err(res.errValue())
        }
    return parseAtDepth(data, nextDepth, f)
}

public fun <T, E> parseNestedWithError(
    data: List<UByte>,
    depth: Depth,
    onParseError: (ParseError) -> E,
    f: (Parser) -> Result<T, E>,
): Result<T, E> {
    val nextDepth =
        when (val res = depth.nested()) {
            is Result.Ok -> res.okValue()
            is Result.Err -> return Result.Err(onParseError(res.errValue()))
        }
    return parseAtDepthWithError(data, nextDepth, onParseError, f)
}

/**
 * Like [parse], but for re-reading a value at the `depth` it was read at.
 */
public fun <T> parseAtDepth(
    data: List<UByte>,
    depth: Depth,
    f: (Parser) -> ParseResult<T>,
): ParseResult<T> = parseAtDepthWithError(data, depth, { it }, f)

public fun <T, E> parseAtDepthWithError(
    data: List<UByte>,
    depth: Depth,
    onParseError: (ParseError) -> E,
    f: (Parser) -> Result<T, E>,
): Result<T, E> {
    val p = Parser.new(data, depth)
    val result =
        when (val res = f(p)) {
            is Result.Ok -> res.okValue()
            is Result.Err -> return Result.Err(res.errValue())
        }
    when (val finishRes = p.finish()) {
        is Result.Ok -> Unit
        is Result.Err -> return Result.Err(onParseError(finishRes.errValue()))
    }
    return Result.Ok(result)
}

/**
 * Parses a single top-level ASN.1 element from `data` (does not allow trailing data).
 */
public fun <T> parseSingle(
    data: List<UByte>,
    codec: Asn1Readable<T>,
): ParseResult<T> = parse(data) { p -> p.readElement(codec) }

public fun <T> parseBytes(
    data: ByteArray,
    f: (Parser) -> ParseResult<T>,
): ParseResult<T> = parse(data.asUByteList(), f)

public fun <T> parseSingleBytes(
    data: ByteArray,
    codec: Asn1Readable<T>,
): ParseResult<T> = parseSingle(data.asUByteList(), codec)

/**
 * Attempts to parse the [Tlv] at the start of `data` (allows trailing data).
 * If successful, the [Tlv] and the trailing data after it are returned; if
 * unsuccessful a [ParseError] is returned.
 */
public fun stripTlv(data: List<UByte>): ParseResult<Pair<Tlv, List<UByte>>> {
    val p = Parser.new(data, Depth.ROOT)
    val tlv =
        when (val res = p.readTlv()) {
            is Result.Ok -> res.okValue()
            is Result.Err -> return Result.Err(res.errValue())
        }
    return Result.Ok(Pair(tlv, p.remainingBytes()))
}

public fun stripTlvBytes(data: ByteArray): ParseResult<Pair<Tlv, List<UByte>>> =
    stripTlv(data.asUByteList())

private class ByteArrayAsUByteList(
    private val backing: ByteArray,
) : AbstractList<UByte>(),
    RandomAccess {
    override val size: Int
        get() = backing.size

    override fun get(index: Int): UByte = backing[index].toUByte()
}

public fun ByteArray.asUByteList(): List<UByte> = ByteArrayAsUByteList(this)

/**
 * Encapsulates an ongoing parse. For almost all use-cases the correct
 * entry-point is [parse] or [parseSingle].
 */
public class Parser internal constructor(
    private var data: List<UByte>,
    private val depth: Depth,
) {
    public fun depth(): Depth = depth

    internal fun remainingBytes(): List<UByte> = data

    internal fun finish(): ParseResult<Unit> {
        if (!isEmpty()) {
            return Result.Err(ParseError.new(ParseErrorKind.ExtraData))
        }
        return Result.Ok(Unit)
    }

    internal fun cloneInternal(): Parser = Parser(data, depth)

    /**
     * Returns the tag of the next element, without consuming it.
     */
    public fun peekTag(): Tag? =
        when (val res = Tag.fromBytes(data)) {
            is Result.Ok -> res.okValue().first
            is Result.Err -> null
        }

    internal fun readTag(): ParseResult<Tag> {
        val (tag, rest) =
            when (val res = Tag.fromBytes(data)) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        data = rest
        return Result.Ok(tag)
    }

    private fun readU8(): ParseResult<UByte> {
        val bytes =
            when (val res = readBytes(1)) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        return Result.Ok(bytes[0])
    }

    private fun readBytesLong(length: Long): ParseResult<List<UByte>> {
        if (length < 0L) {
            return Result.Err(ParseError.new(ParseErrorKind.InvalidLength))
        }
        val available = data.size.toLong()
        if (length > available) {
            val neededLong = length - available
            val needed = if (neededLong > Int.MAX_VALUE.toLong()) Int.MAX_VALUE else neededLong.toInt()
            return Result.Err(ParseError.new(ParseErrorKind.ShortData(needed)))
        }
        val count = length.toInt()
        val result = data.subList(0, count)
        data = data.subList(count, data.size)
        return Result.Ok(result)
    }

    private fun readBytes(length: Int): ParseResult<List<UByte>> = readBytesLong(length.toLong())

    private fun readLength(): ParseResult<Long> {
        val b0 =
            when (val res = readU8()) {
                is Result.Ok -> res.okValue().toInt()
                is Result.Err -> return Result.Err(res.errValue())
            }
        if ((b0 and 0x80) == 0) {
            return Result.Ok(b0.toLong())
        }
        return when (b0) {
            0x81 -> {
                val length =
                    when (val res = readU8()) {
                        is Result.Ok -> res.okValue().toLong()
                        is Result.Err -> return Result.Err(res.errValue())
                    }
                // Do not allow values < 0x80 to be encoded using the long form
                if (length < 0x80L) {
                    return Result.Err(ParseError.new(ParseErrorKind.InvalidLength))
                }
                Result.Ok(length)
            }
            0x82 -> {
                val bytes =
                    when (val res = readBytes(2)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return Result.Err(res.errValue())
                    }
                val length = (bytes[0].toLong() shl 8) or bytes[1].toLong()
                // Enforce minimal encoding (>= 0x100)
                if (length < 0x100L) {
                    return Result.Err(ParseError.new(ParseErrorKind.InvalidLength))
                }
                Result.Ok(length)
            }
            0x83 -> {
                val bytes =
                    when (val res = readBytes(3)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return Result.Err(res.errValue())
                    }
                val length = (bytes[0].toLong() shl 16) or (bytes[1].toLong() shl 8) or bytes[2].toLong()
                if (length < 0x10000L) {
                    return Result.Err(ParseError.new(ParseErrorKind.InvalidLength))
                }
                Result.Ok(length)
            }
            0x84 -> {
                val bytes =
                    when (val res = readBytes(4)) {
                        is Result.Ok -> res.okValue()
                        is Result.Err -> return Result.Err(res.errValue())
                    }
                val length =
                    (bytes[0].toLong() shl 24) or
                        (bytes[1].toLong() shl 16) or
                        (bytes[2].toLong() shl 8) or
                        bytes[3].toLong()
                if (length < 0x1000000L) {
                    return Result.Err(ParseError.new(ParseErrorKind.InvalidLength))
                }
                Result.Ok(length)
            }
            // We only support four-byte lengths
            else -> Result.Err(ParseError.new(ParseErrorKind.InvalidLength))
        }
    }

    public fun readTlv(): ParseResult<Tlv> {
        val initialData = data
        val tag =
            when (val res = readTag()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        val length =
            when (val res = readLength()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        val tlvData =
            when (val res = readBytesLong(length)) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        val fullData = initialData.subList(0, initialData.size - data.size)
        return Result.Ok(Tlv(tag = tag, data = tlvData, fullData = fullData))
    }

    /**
     * Tests whether there is any data remaining in the Parser.
     */
    public fun isEmpty(): Boolean = data.isEmpty()

    /**
     * Reads a single ASN.1 element from the parser using [codec].
     */
    public fun <T> readElement(codec: Asn1Readable<T>): ParseResult<T> = codec.parse(this)

    /**
     * Reads an optional ASN.1 element if the next tag matches [codec].
     */
    public fun <T> readOptionalElement(codec: Asn1Readable<T>): ParseResult<T?> {
        val tag = peekTag()
        return if (tag != null && codec.canParse(tag)) {
            when (val res = readElement(codec)) {
                is Result.Ok -> Result.Ok(res.okValue())
                is Result.Err -> Result.Err(res.errValue())
            }
        } else {
            Result.Ok(null)
        }
    }

    /**
     * Reads an EXPLICIT tagged element when the tag is not known at compile time.
     */
    public fun <T> readExplicitElement(
        tag: UInt,
        codec: Asn1Readable<T>,
    ): ParseResult<T> {
        val expectedTag = explicitTag(tag)
        val tlv =
            when (val res = readTlv()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        if (tlv.tag() != expectedTag) {
            return Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = tlv.tag())))
        }
        return parseNested(tlv.data(), depth) { p -> p.readElement(codec) }
    }

    /**
     * Reads an IMPLICIT tagged element when the tag is not known at compile time.
     */
    public fun <T> readImplicitElement(
        tag: UInt,
        codec: SimpleAsn1Readable<T>,
    ): ParseResult<T> {
        val expectedTag = implicitTag(tag, codec.TAG)
        val tlv =
            when (val res = readTlv()) {
                is Result.Ok -> res.okValue()
                is Result.Err -> return Result.Err(res.errValue())
            }
        if (tlv.tag() != expectedTag) {
            return Result.Err(ParseError.new(ParseErrorKind.UnexpectedTag(actual = tlv.tag())))
        }
        return codec.parseData(tlv.data(), depth)
    }

    public companion object {
        public fun new(
            data: List<UByte>,
            depth: Depth = Depth.ROOT,
        ): Parser = Parser(data, depth)
    }
}
