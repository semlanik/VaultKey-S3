package com.vaultkey.s3.piv

import okio.ByteString
import okio.ByteString.Companion.decodeBase64

object PemCodec {
    const val LABEL_CERTIFICATE = "CERTIFICATE"
    const val LABEL_CERTIFICATE_REQUEST = "CERTIFICATE REQUEST"

    private const val BEGIN_CERTIFICATE = "-----BEGIN CERTIFICATE-----"
    private const val END_CERTIFICATE = "-----END CERTIFICATE-----"

    /** PEM text with 64-character lines, LF line ends and a final newline. */
    fun encode(label: String, der: ByteArray): String = buildString {
        append("-----BEGIN ").append(label).append("-----\n")
        ByteString.of(*der).base64().chunked(64).forEach { line ->
            append(line).append('\n')
        }
        append("-----END ").append(label).append("-----\n")
    }

    /**
     * Accepts a file holding one certificate as PEM (other text around the block is ignored) or DER.
     * Throws [IllegalArgumentException] for anything else, including PEM blocks with another label only.
     */
    fun decodeCertificate(file: ByteArray): ByteArray {
        if (isDerSequence(file)) return file

        val text = String(file, Charsets.ISO_8859_1)
        val begin = text.indexOf(BEGIN_CERTIFICATE)
        if (begin < 0) throw IllegalArgumentException("No certificate PEM block found")

        val bodyStart = begin + BEGIN_CERTIFICATE.length
        val end = text.indexOf(END_CERTIFICATE, bodyStart)
        if (end < 0) throw IllegalArgumentException("Missing certificate PEM end marker")

        val base64 = text.substring(bodyStart, end).filterNot { it.isWhitespace() }
        val decoded = base64.decodeBase64()?.toByteArray()
            ?: throw IllegalArgumentException("Invalid certificate base64")
        if (!isDerSequence(decoded)) {
            throw IllegalArgumentException("Invalid certificate DER")
        }
        return decoded
    }

    private fun isDerSequence(der: ByteArray): Boolean {
        if (der.size < 2 || der[0] != 0x30.toByte()) return false

        val firstLength = der[1].toInt() and 0xff
        val headerSize: Int
        val contentSize: Int
        when (firstLength) {
            in 0..0x7f -> {
                headerSize = 2
                contentSize = firstLength
            }
            0x81 -> {
                if (der.size < 3) return false
                headerSize = 3
                contentSize = der[2].toInt() and 0xff
            }
            0x82 -> {
                if (der.size < 4) return false
                headerSize = 4
                contentSize = ((der[2].toInt() and 0xff) shl 8) or
                    (der[3].toInt() and 0xff)
            }
            else -> return false
        }
        return headerSize + contentSize == der.size
    }
}
