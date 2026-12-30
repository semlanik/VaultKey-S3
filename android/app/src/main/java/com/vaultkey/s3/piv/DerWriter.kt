package com.vaultkey.s3.piv

import java.math.BigInteger
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

internal object DerWriter {
    private const val GENERALIZED_TIME_START = 2524608000L // 2050-01-01T00:00:00Z

    fun tlv(tag: Int, vararg parts: ByteArray): ByteArray {
        val value = parts.fold(ByteArray(0)) { result, part -> result + part }
        require(value.size <= 0xffff) { "DER value is too long" }
        val length = when {
            value.size < 128 -> byteArrayOf(value.size.toByte())
            value.size < 256 -> byteArrayOf(0x81.toByte(), value.size.toByte())
            else -> byteArrayOf(0x82.toByte(), (value.size ushr 8).toByte(), value.size.toByte())
        }
        return byteArrayOf(tag.toByte()) + length + value
    }

    fun sequence(vararg parts: ByteArray): ByteArray = tlv(0x30, *parts)

    fun oid(encoded: ByteArray): ByteArray = tlv(0x06, encoded)

    fun unsignedInteger(encoded: ByteArray): ByteArray = tlv(0x02, BigInteger(1, encoded).toByteArray())

    fun bitString(vararg parts: ByteArray): ByteArray = tlv(0x03, byteArrayOf(0) + parts.fold(ByteArray(0)) { a, b -> a + b })

    fun utf8String(value: String): ByteArray = tlv(0x0c, value.toByteArray(Charsets.UTF_8))

    fun time(epochSec: Long): ByteArray {
        val generalized = epochSec >= GENERALIZED_TIME_START
        val pattern = if (generalized) "yyyyMMddHHmmss'Z'" else "yyMMddHHmmss'Z'"
        val format = SimpleDateFormat(pattern, Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return tlv(if (generalized) 0x18 else 0x17, format.format(Date(epochSec * 1000)).toByteArray(Charsets.US_ASCII))
    }
}
