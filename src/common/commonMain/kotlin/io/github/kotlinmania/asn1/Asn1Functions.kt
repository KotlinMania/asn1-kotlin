package io.github.kotlinmania.asn1

import io.github.kotlinmania.asn1.parser.ParseError
import io.github.kotlinmania.asn1.parser.ParseErrorKind
import io.github.kotlinmania.asn1.parser.ParseResult
import io.github.kotlinmania.asn1.tag.Tag
import io.github.kotlinmania.asn1.tag.TagClass
import io.github.kotlinmania.rustlang.core.result.Result

/**
 * Decodes an `OPTIONAL` ASN.1 value which has a `DEFAULT`. Generaly called
 * immediately after [Parser.readElement].
 */
public fun <T> fromOptionalDefault(v: T?, defaultValue: T): ParseResult<T> =
    when {
        v != null && v == defaultValue -> Result.Err(ParseError.new(ParseErrorKind.EncodedDefault))
        v != null -> {
            val v1 = v
            Result.Ok(v1)
        }
        else -> Result.Ok(defaultValue)
    }

/**
 * Prepares an `OPTIONAL` ASN.1 value which has a `DEFAULT` for writing.
 * Generally called immediately before [Writer.writeElement].
 */
public fun <T> toOptionalDefault(v: T, defaultValue: T): T? =
    if (v == defaultValue) {
        null
    } else {
        v
    }

/**
 * This API is public so that it may be used from macros, but should not be
 * considered a part of the supported API surface.
 */
public fun implicitTag(tag: UInt, innerTag: Tag): Tag = Tag.new(tag, TagClass.ContextSpecific, innerTag.isConstructed())

/**
 * This API is public so that it may be used from macros, but should not be
 * considered a part of the supported API surface.
 */
public fun explicitTag(tag: UInt): Tag = Tag.new(tag, TagClass.ContextSpecific, true)
