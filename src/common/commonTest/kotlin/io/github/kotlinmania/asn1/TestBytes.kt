package io.github.kotlinmania.asn1

internal fun ubytes(vararg values: Int): List<UByte> = values.map { it.toUByte() }

internal fun asciiBytes(s: String): List<UByte> {
    val raw = s.encodeToByteArray()
    val out = ArrayList<UByte>(raw.size)
    for (b in raw) {
        check(b.toInt() in 0..0x7f) { "Non-ASCII byte in asciiBytes(): ${b.toUByte()}" }
        out.add(b.toUByte())
    }
    return out
}

internal fun concatBytes(vararg parts: List<UByte>): List<UByte> {
    val total = parts.sumOf { it.size }
    val out = ArrayList<UByte>(total)
    for (p in parts) {
        out.addAll(p)
    }
    return out
}
