package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.piv.PemCodec
import kotlinx.coroutines.ExperimentalCoroutinesApi
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.util.Base64
import java.util.Random
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
@OptIn(ExperimentalCoroutinesApi::class)
class PemCodecTest {

    @Test
    fun encodeCertificateHasCanonicalFormatting() {
        val der = der(300)
        val encoded = PemCodec.encode(PemCodec.LABEL_CERTIFICATE, der)
        val lines = encoded.split('\n')

        assertEquals("-----BEGIN CERTIFICATE-----", lines.first())
        assertEquals("-----END CERTIFICATE-----", lines[lines.size - 2])
        assertTrue(encoded.endsWith("\n"))
        assertFalse(encoded.endsWith("\n\n"))
        assertFalse(encoded.contains('\r'))
        val body = lines.subList(1, lines.size - 2)
        assertTrue(body.dropLast(1).all { it.length == 64 })
        assertTrue(body.last().length in 1..64)
        assertArrayEquals(der, Base64.getDecoder().decode(body.joinToString("")))
    }

    @Test
    fun encodeExactBodyLinesLeavesNoEmptyLine() {
        val encoded = PemCodec.encode(PemCodec.LABEL_CERTIFICATE, der(188))
        val lines = encoded.split('\n')
        assertEquals(listOf(27, 64, 64, 64, 64, 25, 0), lines.map { it.length })
    }

    @Test
    fun encodeCertificateRequestUsesItsLabel() {
        val encoded = PemCodec.encode(PemCodec.LABEL_CERTIFICATE_REQUEST, der(10))
        assertTrue(encoded.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"))
        assertTrue(encoded.endsWith("-----END CERTIFICATE REQUEST-----\n"))
    }

    @Test
    fun certificateRoundTripsAtSeveralSizes() {
        listOf(104, 304, 2800).forEach { size ->
            val der = der(size - 4)
            assertArrayEquals(der, PemCodec.decodeCertificate(
                PemCodec.encode(PemCodec.LABEL_CERTIFICATE, der).toByteArray()
            ))
        }
    }

    @Test
    fun derInputIsReturnedUnchanged() {
        val der = der(300)
        assertArrayEquals(der, PemCodec.decodeCertificate(der))
    }

    @Test
    fun pemVariantsAreAccepted() {
        val der = der(100)
        val pem = PemCodec.encode(PemCodec.LABEL_CERTIFICATE, der)
        assertArrayEquals(der, PemCodec.decodeCertificate(pem.replace("\n", "\r\n").toByteArray()))
        assertArrayEquals(der, PemCodec.decodeCertificate(("before\n$pem\nafter").toByteArray()))
        assertArrayEquals(der, PemCodec.decodeCertificate(singleLinePem(der).toByteArray()))
        val key = PemCodec.encode("PRIVATE KEY", der(20))
        assertArrayEquals(der, PemCodec.decodeCertificate((key + pem).toByteArray()))
        val second = PemCodec.encode(PemCodec.LABEL_CERTIFICATE, der(200))
        assertArrayEquals(der, PemCodec.decodeCertificate((pem + second).toByteArray()))
        assertArrayEquals(der, PemCodec.decodeCertificate(("\uFEFF$pem").toByteArray()))
    }

    @Test
    fun invalidInputsAreRejected() {
        assertInvalid(ByteArray(0))
        assertInvalid("plain text".toByteArray())
        assertInvalid(PemCodec.encode(PemCodec.LABEL_CERTIFICATE_REQUEST, der(10)).toByteArray())
        val pem = singleLinePem(der(100))
        assertInvalid(pem.substringBefore("-----END").toByteArray())
        assertInvalid(pem.replaceFirst("\n", "\n*").toByteArray())
        assertInvalid(singleLinePem(der(100).also { it[0] = 0x31 }).toByteArray())
        assertInvalid(der(100).copyOf(103))
        assertInvalid(der(100) + 0.toByte())
    }

    private fun singleLinePem(der: ByteArray): String =
        "-----BEGIN CERTIFICATE-----\n${Base64.getEncoder().encodeToString(der)}\n-----END CERTIFICATE-----\n"

    private fun assertInvalid(input: ByteArray) {
        assertThrows(IllegalArgumentException::class.java) { PemCodec.decodeCertificate(input) }
    }

    private fun der(n: Int): ByteArray {
        val random = Random(1)
        return byteArrayOf(0x30, 0x82.toByte(), (n ushr 8).toByte(), n.toByte()) +
            ByteArray(n) { random.nextInt(256).toByte() }
    }
}
