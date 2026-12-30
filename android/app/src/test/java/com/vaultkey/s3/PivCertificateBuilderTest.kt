package com.vaultkey.s3
import android.os.Build
import com.vaultkey.s3.piv.*
import com.vaultkey.s3.protocol.PivAlgorithm
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.*
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.math.BigInteger
import java.security.*
import java.security.cert.*
import java.security.interfaces.*
import java.security.spec.ECGenParameterSpec
import javax.security.auth.x500.X500Principal
import org.robolectric.annotation.Config
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
@OptIn(ExperimentalCoroutinesApi::class)
class PivCertificateBuilderTest {
    private val algorithms = mapOf(PivAlgorithm.P256 to "SHA256withECDSA",
        PivAlgorithm.P384 to "SHA384withECDSA", PivAlgorithm.RSA2048 to "SHA256withRSA")
    private val serial = byteArrayOf(1, 0x23, 0x45, 0x67, 0x89.toByte(), 0xAB.toByte(), 0xCD.toByte(), 0xEF.toByte())
    private val rsaPair: KeyPair by lazy {
        KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
    }
    private fun keyPair(alg: PivAlgorithm): KeyPair = when (alg) {
        PivAlgorithm.RSA2048 -> rsaPair
        else -> KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec(if (alg == PivAlgorithm.P256) "secp256r1" else "secp384r1"))
        }.generateKeyPair()
    }
    private fun BigInteger.fixed(size: Int): ByteArray {
        val raw = toByteArray(); val value = if (raw.size > 1 && raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
        return ByteArray(size - value.size) + value
    }
    private fun publicKey(alg: PivAlgorithm, pair: KeyPair): PivPublicKey {
        val bytes = when (alg) {
            PivAlgorithm.RSA2048 -> (pair.public as RSAPublicKey).modulus.fixed(256)
            else -> {
                val size = if (alg == PivAlgorithm.P256) 32 else 48; val w = (pair.public as ECPublicKey).w
                byteArrayOf(4) + w.affineX.fixed(size) + w.affineY.fixed(size)
            }
        }
        return PivPublicKey(alg, bytes)
    }
    private fun signer(alg: PivAlgorithm, pair: KeyPair): suspend (ByteArray) -> ByteArray = { digest ->
        assertEquals(if (alg == PivAlgorithm.P384) 48 else 32, digest.size); val prefix = "3031300d060960864801650304020105000420".chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val (name, input) = if (alg == PivAlgorithm.RSA2048) "NONEwithRSA" to (prefix + digest)
        else "NONEwithECDSA" to digest
        Signature.getInstance(name).run { initSign(pair.private); update(input); sign() }
    }
    private suspend fun selfSigned(alg: PivAlgorithm, pair: KeyPair, name: String = "Alice Example",
        serial: ByteArray = this.serial, before: Long = 1767225600, after: Long = 1924991999): ByteArray =
        PivCertificateBuilder.selfSignedCertificate(name, publicKey(alg, pair), serial, before, after, signer(alg, pair))
    private fun certificate(bytes: ByteArray): X509Certificate =
        CertificateFactory.getInstance("X.509").generateCertificate(bytes.inputStream()) as X509Certificate
    private data class Der(val tag: Int, val value: ByteArray, val encoded: ByteArray)
    private class DerReader(private val bytes: ByteArray) {
        private var offset = 0
        fun read(): Der {
            val start = offset; val tag = bytes[offset++].toInt() and 255
            val first = bytes[offset++].toInt() and 255
            val length = if (first and 128 == 0) first else {
                var value = 0
                repeat(first and 127) { value = (value shl 8) or (bytes[offset++].toInt() and 255) }
                value
            }
            val value = bytes.copyOfRange(offset, offset + length); offset += length
            return Der(tag, value, bytes.copyOfRange(start, offset))
        }
        fun children(): List<Der> {
            val result = mutableListOf<Der>()
            while (offset < bytes.size) result += read()
            assertEquals(bytes.size, offset); return result
        }
    }
    @Test fun selfSignedCertificates() = runTest {
        for ((alg, signatureAlgorithm) in algorithms) {
            val pair = keyPair(alg); val encoded = selfSigned(alg, pair)
            val cert = certificate(encoded); cert.verify(pair.public); assertEquals(pair.public, cert.publicKey)
            assertEquals(3, cert.version); assertEquals(BigInteger(1, serial), cert.serialNumber)
            assertEquals(1767225600L, cert.notBefore.time / 1000); assertEquals(1924991999L, cert.notAfter.time / 1000)
            assertEquals(cert.subjectX500Principal, cert.issuerX500Principal); assertEquals("CN=Alice Example", cert.subjectX500Principal.getName(X500Principal.RFC2253))
            assertTrue(cert.sigAlgName.equals(signatureAlgorithm, ignoreCase = true)); assertEquals(-1, cert.basicConstraints); assertEquals(setOf("2.5.29.19"), cert.criticalExtensionOIDs)
            assertTrue(cert.nonCriticalExtensionOIDs == null || cert.nonCriticalExtensionOIDs.isEmpty()); assertArrayEquals(encoded, cert.encoded)
        }
    }
    @Test fun certificationRequests() = runTest {
        for ((alg, signatureAlgorithm) in algorithms) {
            val pair = keyPair(alg); val encoded = PivCertificateBuilder.certificationRequest(
                "Alice Example", publicKey(alg, pair), signer(alg, pair))
            val outer = DerReader(encoded).read(); assertEquals(0x30, outer.tag); assertArrayEquals(encoded, outer.encoded)
            val top = DerReader(outer.value).children()
            assertEquals(3, top.size); assertEquals(listOf(0x30, 0x30, 0x03), top.map { it.tag })
            val certificateParts = DerReader(DerReader(selfSigned(alg, pair)).read().value).children()
            assertArrayEquals(certificateParts[1].encoded, top[1].encoded)
            assertEquals(0, top[2].value[0].toInt()); val verifier = Signature.getInstance(signatureAlgorithm)
            verifier.initVerify(pair.public); verifier.update(top[0].encoded)
            assertTrue(verifier.verify(top[2].value.copyOfRange(1, top[2].value.size))); val fields = DerReader(top[0].value).children()
            assertEquals(4, fields.size); assertEquals(0x02, fields[0].tag)
            assertArrayEquals(byteArrayOf(0), fields[0].value); assertEquals("CN=Alice Example", X500Principal(fields[1].encoded).getName(X500Principal.RFC2253))
            assertArrayEquals(pair.public.encoded, fields[2].encoded)
            assertArrayEquals(byteArrayOf(0xa0.toByte(), 0), fields[3].encoded)
        }
    }
    @Test fun certificateEncodingEdgeCases() = runTest {
        val pair = keyPair(PivAlgorithm.P256)
        val highSerial = byteArrayOf(0xff.toByte(), 1); val high = certificate(selfSigned(PivAlgorithm.P256, pair, serial = highSerial))
        assertEquals(BigInteger(1, highSerial), high.serialNumber); assertEquals(1, high.serialNumber.signum())
        val leading = certificate(selfSigned(PivAlgorithm.P256, pair, serial = byteArrayOf(0, 0, 5))); assertEquals(BigInteger.valueOf(5), leading.serialNumber)
        val generalized = certificate(selfSigned(PivAlgorithm.P256, pair, after = 2871763199)); assertEquals(2871763199L, generalized.notAfter.time / 1000)
        val unicode = certificate(selfSigned(PivAlgorithm.P256, pair, name = "Zoë Müller")); assertEquals("CN=Zoë Müller", unicode.subjectX500Principal.getName(X500Principal.RFC2253))
        val longest = "a".repeat(64)
        assertEquals("CN=$longest", certificate(selfSigned(PivAlgorithm.P256, pair, name = longest)).subjectX500Principal.getName(X500Principal.RFC2253))
    }
    @Test fun invalidSelfSignedArguments() = runTest {
        val pair = keyPair(PivAlgorithm.P256); val invalid = listOf(Triple("", 1767225600L, 1924991999L), Triple(" ", 1767225600L, 1924991999L),
            Triple("a".repeat(65), 1767225600L, 1924991999L), Triple("Alice Example", 1924991999L, 1767225600L),
            Triple("Alice Example", 1767225600L, 1767225600L))
        for ((name, before, after) in invalid) {
            try {
                selfSigned(PivAlgorithm.P256, pair, name, before = before, after = after); fail("Expected IllegalArgumentException")
            } catch (_: IllegalArgumentException) {}
        }
    }
}
