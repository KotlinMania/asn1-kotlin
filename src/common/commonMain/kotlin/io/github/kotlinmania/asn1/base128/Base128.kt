// port-lint: source base128.rs
package io.github.kotlinmania.asn1.base128

import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.parser.ParseResult
import io.github.kotlinmania.rustlang.core.U128
import io.github.kotlinmania.rustlang.core.result.Result

public val INT_MAX_BYTES: UInt = 19u // ceil(128 / 7)

public fun readBase128Int(data: List<UByte>): ParseResult<Pair<U128, List<UByte>>> {
    var data1 = data
    var ret = U128.ZERO
    for (i in 0u until INT_MAX_BYTES) {
        val b = data1.firstOrNull() ?: return Result.Err(ParseError.new(ParseErrorKind.ShortData(needed = 1)))
        data1 = data1.subList(1, data1.size)
        if (ret > (U128.MAX_VALUE shr 7)) {
            return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
        }
        ret = (ret shl 7) or U128.fromUByte(b and 0x7fu.toUByte())
        // Integers must be minimally encoded. `i == 0 && 0x80` would mean
        // that the first byte had a value of 0, which is non-minimal.
        if (i == 0u && b == 0x80u.toUByte()) {
            return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
        }
        if ((b and 0x80u.toUByte()) == 0u.toUByte()) {
            return Result.Ok(Pair(ret, data1))
        }
    }
    return Result.Err(ParseError.new(ParseErrorKind.InvalidValue))
}

internal fun u128LeadingZeros(n: U128): UInt {
    val hi = n.high
    if (hi != 0uL) {
        return hi.countLeadingZeroBits().toUInt()
    }
    return 64u + n.low.countLeadingZeroBits().toUInt()
}

public fun base128Length(n: U128): Int {
    val bits = 128u - u128LeadingZeros(n or U128.ONE)
    val bytes = (bits + 6u) / 7u
    return bytes.toInt()
}

public fun writeBase128Int(
    data: MutableList<UByte>,
    n: U128,
): Int? {
    val length = base128Length(n)
    if (data.size < length) {
        return null
    }
    if (n == U128.ZERO) {
        data[0] = 0u.toUByte()
        return 1
    }
    var writeIdx = 0
    for (i in (0 until length).reversed()) {
        var o = (n shr (i * 7)).toUByte() and 0x7fu.toUByte()
        if (i != 0) {
            o = o or 0x80u.toUByte()
        }
        data[writeIdx] = o
        writeIdx += 1
    }
    return length
}
