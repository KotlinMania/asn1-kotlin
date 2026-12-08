// port-lint: source object_identifier.rs
@file:OptIn(ExperimentalUnsignedTypes::class)

package io.github.kotlinmania.asn1.objectidentifier

import io.github.kotlinmania.asn1.base128.readBase128Int
import io.github.kotlinmania.asn1.base128.writeBase128Int
import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.parser.ParseResult
import io.github.kotlinmania.rustlang.core.U128
import io.github.kotlinmania.rustlang.core.fmt.DebugStruct
import io.github.kotlinmania.rustlang.core.fmt.Error
import io.github.kotlinmania.rustlang.core.result.Result

public val MAX_OID_LENGTH: Int = 63

internal fun parseU128Decimal(text: String): U128? {
    if (text.isEmpty()) return null
    val ten = U128.fromInt(10)
    val cutoff = U128.MAX_VALUE / ten
    val cutlim = (U128.MAX_VALUE % ten).toInt()
    var acc = U128.ZERO
    for (ch in text) {
        if (ch !in '0'..'9') return null
        val d = ch - '0'
        if (acc > cutoff || (acc == cutoff && d > cutlim)) return null
        acc = (acc * ten) + U128.fromInt(d)
    }
    return acc
}

/**
 * Represents an ASN.1 `OBJECT IDENTIFIER`.
 */
public open class ObjectIdentifier(
    public var derEncoded: UByteArray,
    public var derEncodedLen: UByte,
) {
    public open fun clone(): ObjectIdentifier = ObjectIdentifier(derEncoded.copyOf(), derEncodedLen)

    /**
     * As DER encoded octet slice.
     */
    public open fun asDer(): List<UByte> = derEncoded.sliceArray(0 until derEncodedLen.toInt()).asList()

    public open fun fmt(f: StringBuilder): Result<Unit, Error> {
        DebugStruct(f, "ObjectIdentifier").field("oid", OidFormatter(this).toString()).finish()
        return Result.Ok(Unit)
    }

    /**
     * Converts an `ObjectIdentifier` to a dotted string, e.g.
     * "1.2.840.113549".
     */
    public open fun fmtDisplay(f: StringBuilder): Result<Unit, Error> {
        f.append(OidFormatter(this).toString())
        return Result.Ok(Unit)
    }

    public fun toDebugString(): String = "ObjectIdentifier { oid: ${OidFormatter(this)} }"

    override fun toString(): String = OidFormatter(this).toString()

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ObjectIdentifier) return false
        return asDer() == other.asDer()
    }

    override fun hashCode(): Int = asDer().hashCode()

    public companion object {
        /**
         * Parses an OID from a dotted string, e.g. `"1.2.840.113549"`.
         */
        public fun fromString(oid: String): ObjectIdentifier? {
            val parts = oid.split('.')
            if (parts.size < 2) return null
            val first = parseU128Decimal(parts[0]) ?: return null
            val second = parseU128Decimal(parts[1]) ?: return null
            val two = U128.fromInt(2)
            val forty = U128.fromInt(40)
            if (first > two || (first < two && second >= forty)) {
                return null
            }
            val derList = MutableList(MAX_OID_LENGTH) { 0u.toUByte() }
            var derDataLen = 0
            val firstArc = (forty * first) + second
            val firstWritten =
                writeBase128Int(derList.subList(derDataLen, derList.size), firstArc) ?: return null
            derDataLen += firstWritten
            for (i in 2 until parts.size) {
                val arc = parseU128Decimal(parts[i]) ?: return null
                val written =
                    writeBase128Int(derList.subList(derDataLen, derList.size), arc) ?: return null
                derDataLen += written
            }
            val arr = UByteArray(MAX_OID_LENGTH) { idx -> derList[idx] }
            return ObjectIdentifier(derEncoded = arr, derEncodedLen = derDataLen.toUByte())
        }

        /**
         * Creates an `ObjectIdentifier` from its DER representation.
         */
        public fun fromDer(data: List<UByte>): ParseResult<ObjectIdentifier> {
            if (data.isEmpty()) {
                return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
            } else if (data.size > MAX_OID_LENGTH) {
                return Result.Err(ParseError.new(ParseErrorKind.OidTooLong))
            }
            var rem = data
            while (rem.isNotEmpty()) {
                val parsed =
                    when (
                        val r =
                            readBase128Int(rem).mapErr {
                                ParseError.new(ParseErrorKind.InvalidValue)
                            }
                    ) {
                        is Result.Ok -> r.okValue()
                        is Result.Err -> return Result.Err(r.errValue())
                    }
                rem = parsed.second
            }
            val storage = UByteArray(MAX_OID_LENGTH) { idx -> if (idx < data.size) data[idx] else 0u.toUByte() }
            return Result.Ok(ObjectIdentifier(derEncoded = storage, derEncodedLen = data.size.toUByte()))
        }

        /**
         * Creates an `ObjectIdentifier` from its DER representation without validation.
         */
        public fun fromDerUnchecked(
            data: UByteArray,
            dataLen: UByte,
        ): ObjectIdentifier = ObjectIdentifier(derEncoded = data.copyOf(), derEncodedLen = dataLen)
    }
}

public fun oid(vararg arcs: Int): ObjectIdentifier =
    ObjectIdentifier.fromString(arcs.joinToString("."))
        ?: throw IllegalArgumentException("Invalid OID arcs: ${arcs.joinToString(".")}")

public open class OidFormatter(
    public var value: ObjectIdentifier,
) {
    public var field0: ObjectIdentifier
        get() = value
        set(v) {
            value = v
        }

    public open fun fmt(f: StringBuilder): Result<Unit, Error> {
        f.append(toString())
        return Result.Ok(Unit)
    }

    override fun toString(): String {
        val sb = StringBuilder()
        var rem = value.asDer()
        val firstRes = readBase128Int(rem).unwrap()
        val firstArc = firstRes.first
        rem = firstRes.second
        val forty = U128.fromInt(40)
        val eighty = U128.fromInt(80)
        if (firstArc < eighty) {
            sb.append("${firstArc / forty}.${firstArc % forty}")
        } else {
            sb.append("2.${firstArc - eighty}")
        }
        while (rem.isNotEmpty()) {
            val nextRes = readBase128Int(rem).unwrap()
            sb.append(".${nextRes.first}")
            rem = nextRes.second
        }
        return sb.toString()
    }

    public companion object
}
