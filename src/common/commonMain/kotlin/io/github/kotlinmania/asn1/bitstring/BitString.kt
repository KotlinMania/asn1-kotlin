// port-lint: source bit_string.rs
package io.github.kotlinmania.asn1.bitstring

import io.github.kotlinmania.rustlang.alloc.alloc.Global
import io.github.kotlinmania.rustlang.alloc.vec.Vec

/**
 * Represents an ASN.1 `BIT STRING` whose contents is borrowed.
 */
public open class BitString internal constructor(
    public var data: List<UByte>,
    internal var paddingBits: UByte,
) {
    public open fun clone(): BitString = BitString(data.toList(), paddingBits)

    /**
     * Returns a sequence of bytes representing the data in the `BIT STRING`. Padding bits will
     * always be 0.
     */
    public open fun asBytes(): List<UByte> = this.data

    /**
     * Returns the number of padding bits. Will always be in [0, 8).
     */
    public open fun paddingBits(): UByte = this.paddingBits

    /**
     * Returns whether the requested bit is set. Padding bits will always return false and
     * asking for bits that exceed the length of the bit string will also return false.
     */
    public open fun hasBitSet(n: Int): Boolean {
        if (n < 0) return false
        val idx = n / 8
        val v = (1 shl (7 - (n and 0x07))).toUByte()
        return if (this.data.size < (idx + 1)) {
            false
        } else {
            (this.data[idx] and v) != 0u.toUByte()
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is BitString) return false
        return data == other.data && paddingBits == other.paddingBits
    }

    override fun hashCode(): Int {
        var result = data.hashCode()
        result = 31 * result + paddingBits.hashCode()
        return result
    }

    public companion object {
        public fun new(
            data: List<UByte>,
            paddingBits: UByte,
        ): BitString? {
            if (paddingBits > 7u.toUByte() || (data.isEmpty() && paddingBits != 0u.toUByte())) {
                return null
            }
            val mask = ((1u shl paddingBits.toInt()) - 1u).toUByte()
            if (paddingBits > 0u.toUByte() && (data[data.size - 1] and mask) != 0u.toUByte()) {
                return null
            }
            return BitString(data = data.toList(), paddingBits = paddingBits)
        }
    }
}

/**
 * Represents an ASN.1 `BIT STRING` whose contents is owned.
 */
public open class OwnedBitString internal constructor(
    dataCtorArg: List<UByte>,
    public var paddingBits: UByte,
) {
    public var data: List<UByte> = dataCtorArg.toList()
        internal set

    public open fun clone(): OwnedBitString = OwnedBitString(data.toList(), paddingBits)

    public open fun asBitstring(): BitString = BitString.new(this.data, this.paddingBits)!!

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is OwnedBitString) return false
        return data == other.data && paddingBits == other.paddingBits
    }

    override fun hashCode(): Int {
        var result = data.hashCode()
        result = 31 * result + paddingBits.hashCode()
        return result
    }

    public companion object {
        public operator fun invoke(
            data: Vec<UByte, Global>,
            paddingBits: UByte,
        ): OwnedBitString = OwnedBitString(dataCtorArg = data.asSlice(), paddingBits = paddingBits)

        public fun new(
            data: Vec<UByte, Global>,
            paddingBits: UByte,
        ): OwnedBitString? = new(data.asSlice(), paddingBits)

        public fun new(
            data: List<UByte>,
            paddingBits: UByte,
        ): OwnedBitString? {
            BitString.new(data, paddingBits) ?: return null
            return OwnedBitString(dataCtorArg = data, paddingBits = paddingBits)
        }
    }
}
