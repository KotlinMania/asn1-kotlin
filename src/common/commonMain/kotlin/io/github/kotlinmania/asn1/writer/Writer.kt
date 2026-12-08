// port-lint: source writer.rs
package io.github.kotlinmania.asn1.writer

import io.github.kotlinmania.asn1.explicitTag
import io.github.kotlinmania.asn1.implicitTag
import io.github.kotlinmania.asn1.tag.Tag
import io.github.kotlinmania.asn1.types.Asn1Writable
import io.github.kotlinmania.asn1.types.SimpleAsn1Writable
import io.github.kotlinmania.rustlang.core.result.Result

/**
 * `WriteError` are returned when there is an error writing the ASN.1 data.
 */
public enum class WriteError {
    AllocationError,
    InvalidSetOrdering,
    ;

    public fun display(): String =
        when (this) {
            AllocationError -> "allocation error"
            InvalidSetOrdering -> "SET elements are not in DER order"
        }

    override fun toString(): String = display()
}

public typealias WriteResult<T> = Result<T, WriteError>

public typealias WriteUnitResult = Result<Unit, WriteError>

public class WriteBuf(
    private val data: MutableList<UByte> = mutableListOf(),
) {
    public fun len(): Int = data.size

    public fun asSlice(): List<UByte> = data

    public fun asMutSlice(): MutableList<UByte> = data

    public fun toUByteList(): List<UByte> = data.toList()

    public fun toByteArray(): ByteArray = ByteArray(data.size) { idx -> data[idx].toByte() }

    /**
     * Reserve space for up to `len` additional bytes.
     */
    public fun reserveAdditional(len: Int): WriteUnitResult {
        if (len < 0) {
            return Result.Err(WriteError.AllocationError)
        }
        return Result.Ok(Unit)
    }

    public fun pushByte(b: UByte): WriteUnitResult {
        data.add(b)
        return Result.Ok(Unit)
    }

    public fun pushSlice(slice: List<UByte>): WriteUnitResult {
        data.addAll(slice)
        return Result.Ok(Unit)
    }

    public fun pushBytes(slice: ByteArray): WriteUnitResult {
        for (b in slice) {
            data.add(b.toUByte())
        }
        return Result.Ok(Unit)
    }

    public companion object {
        public fun new(data: MutableList<UByte> = mutableListOf()): WriteBuf = WriteBuf(data)
    }
}

internal fun lengthLength(length: Int): UByte {
    val u = length.toUInt()
    val bitsUsed = 32 - u.countLeadingZeroBits()
    val bytesNeeded = if (bitsUsed == 0) 0 else (bitsUsed + 7) / 8
    return bytesNeeded.toUByte()
}

/**
 * Calculate the number of bytes needed to encode a length field for the given content length.
 * This includes the length-of-length byte for lengths >= 128.
 */
internal fun lengthEncodingSize(contentLength: Int): Int =
    if (contentLength < 128) {
        1
    } else {
        1 + lengthLength(contentLength).toInt()
    }

internal fun insertAtPosition(
    buf: WriteBuf,
    pos: Int,
    data: List<UByte>,
): WriteUnitResult {
    for (i in 0 until data.size) {
        when (val res = buf.pushByte(0u)) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(res.errValue())
        }
    }
    val slice = buf.asMutSlice()
    val moveCount = slice.size - data.size - pos
    for (i in moveCount - 1 downTo 0) {
        slice[pos + data.size + i] = slice[pos + i]
    }
    for (i in 0 until data.size) {
        slice[pos + i] = data[i]
    }
    return Result.Ok(Unit)
}

/**
 * Encapsulates an ongoing write. For almost all use-cases the correct
 * entrypoint is [write] or [writeSingle].
 */
public class Writer(
    public val buf: WriteBuf,
) {
    /**
     * Writes a single element to the output.
     */
    public fun <T> writeElement(
        value: T,
        codec: Asn1Writable<T>,
    ): WriteUnitResult {
        val len = codec.encodedLength(value)
        if (len != null) {
            when (val res = buf.reserveAdditional(len)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
        }
        return codec.write(value, this)
    }

    /**
     * Writes a TLV with the specified tag where the value is any bytes
     * written to the [WriteBuf] in the callback. The length portion of the
     * TLV is automatically computed.
     *
     * If `contentLength` is provided, it reduces the number of
     * re-allocations required.
     */
    public fun writeTlv(
        tag: Tag,
        contentLength: Int?,
        body: (WriteBuf) -> WriteUnitResult,
    ): WriteUnitResult = writeTlvWithError(tag, contentLength, { it }, body)

    public fun <E> writeTlvWithError(
        tag: Tag,
        contentLength: Int?,
        onWriteError: (WriteError) -> E,
        body: (WriteBuf) -> Result<Unit, E>,
    ): Result<Unit, E> {
        when (val res = tag.writeTo(buf)) {
            is Result.Ok -> Unit
            is Result.Err -> return Result.Err(onWriteError(res.errValue()))
        }

        if (contentLength != null) {
            // Optimized path: write the correct length encoding upfront
            if (contentLength < 128) {
                when (val res = buf.pushByte(contentLength.toUByte())) {
                    is Result.Ok -> Unit
                    is Result.Err -> return Result.Err(onWriteError(res.errValue()))
                }
            } else {
                val numLengthBytes = lengthLength(contentLength)
                when (val res = buf.pushByte((0x80 or numLengthBytes.toInt()).toUByte())) {
                    is Result.Ok -> Unit
                    is Result.Err -> return Result.Err(onWriteError(res.errValue()))
                }
                for (i in numLengthBytes.toInt() downTo 1) {
                    val shift = (i - 1) * 8
                    val b = (contentLength ushr shift).toUByte()
                    when (val res = buf.pushByte(b)) {
                        is Result.Ok -> Unit
                        is Result.Err -> return Result.Err(onWriteError(res.errValue()))
                    }
                }
            }
            val startLen = buf.len()
            when (val res = body(buf)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            check(contentLength == buf.len() - startLen) {
                "contentLength ($contentLength) did not match written byte count (${buf.len() - startLen})"
            }
            return Result.Ok(Unit)
        } else {
            // Write a placeholder and then fix the length up later as required.
            when (val res = buf.pushByte(0u)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(onWriteError(res.errValue()))
            }
            val startLen = buf.len()
            when (val res = body(buf)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
            when (val res = insertLength(startLen)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(onWriteError(res.errValue()))
            }
            return Result.Ok(Unit)
        }
    }

    private fun insertLength(startLen: Int): WriteUnitResult {
        val addedLen = buf.len() - startLen
        if (addedLen >= 128) {
            val n = lengthLength(addedLen)
            buf.asMutSlice()[startLen - 1] = (0x80 or n.toInt()).toUByte()
            val lengthBytes =
                MutableList(n.toInt()) { idx ->
                    val i = n.toInt() - idx
                    (addedLen ushr ((i - 1) * 8)).toUByte()
                }
            when (val res = insertAtPosition(buf, startLen, lengthBytes)) {
                is Result.Ok -> Unit
                is Result.Err -> return Result.Err(res.errValue())
            }
        } else {
            buf.asMutSlice()[startLen - 1] = addedLen.toUByte()
        }
        return Result.Ok(Unit)
    }

    /**
     * This is an alias for `writeElement(value, Asn1Explicit(tag, codec))`.
     */
    public fun <T> writeExplicitElement(
        value: T,
        tag: UInt,
        codec: Asn1Writable<T>,
    ): WriteUnitResult {
        val explicit = explicitTag(tag)
        return writeTlv(explicit, codec.encodedLength(value)) { dest ->
            new(dest).writeElement(value, codec)
        }
    }

    /**
     * This is an alias for `writeElement(value, Asn1Implicit(tag, codec))`.
     */
    public fun <T> writeImplicitElement(
        value: T,
        tag: UInt,
        codec: SimpleAsn1Writable<T>,
    ): WriteUnitResult {
        val implicit = implicitTag(tag, codec.TAG)
        return writeTlv(implicit, codec.dataLength(value)) { dest ->
            codec.writeData(value, dest)
        }
    }

    public companion object {
        public fun new(buf: WriteBuf): Writer = Writer(buf)
    }
}

/**
 * Constructs a writer and invokes a callback which writes ASN.1 elements into
 * the writer, then returns the generated DER bytes.
 */
public fun write(f: (Writer) -> WriteUnitResult): WriteResult<List<UByte>> {
    val v = WriteBuf.new()
    val w = Writer.new(v)
    return when (val res = f(w)) {
        is Result.Ok -> Result.Ok(v.toUByteList())
        is Result.Err -> Result.Err(res.errValue())
    }
}

public fun <E> writeWithError(f: (Writer) -> Result<Unit, E>): Result<List<UByte>, E> {
    val v = WriteBuf.new()
    val w = Writer.new(v)
    return when (val res = f(w)) {
        is Result.Ok -> Result.Ok(v.toUByteList())
        is Result.Err -> Result.Err(res.errValue())
    }
}

/**
 * Writes a single top-level ASN.1 element, returning the generated DER bytes.
 */
public fun <T> writeSingle(
    v: T,
    codec: Asn1Writable<T>,
): WriteResult<List<UByte>> = write { w -> w.writeElement(v, codec) }

public fun writeBytes(f: (Writer) -> WriteUnitResult): WriteResult<ByteArray> =
    write(f).map { list -> ByteArray(list.size) { idx -> list[idx].toByte() } }

public fun <T> writeSingleBytes(
    v: T,
    codec: Asn1Writable<T>,
): WriteResult<ByteArray> = writeSingle(v, codec).map { list -> ByteArray(list.size) { idx -> list[idx].toByte() } }
