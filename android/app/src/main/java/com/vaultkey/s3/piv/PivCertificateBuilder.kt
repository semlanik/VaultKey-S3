package com.vaultkey.s3.piv

import com.vaultkey.s3.protocol.PivAlgorithm
import java.security.MessageDigest
import java.security.cert.CertificateFactory

/** Public half of a PIV key as reported by the dongle (EC: 04 || X || Y, RSA: 256-byte modulus). */
class PivPublicKey(val algorithm: PivAlgorithm, val bytes: ByteArray)

/**
 * Writes X.509 and PKCS#10 structures. The private key stays on the dongle: [sign] receives the digest
 * (SHA-256 for P-256 and RSA, SHA-384 for P-384) and returns the raw signature (ECDSA as DER, RSA as 256 bytes).
 */
object PivCertificateBuilder {

    /**
     * DER of a self-signed X.509 v3 certificate with subject and issuer CN=[commonName].
     * The only extension is a critical BasicConstraints with an empty SEQUENCE (not a CA).
     */
    suspend fun selfSignedCertificate(
        commonName: String,
        publicKey: PivPublicKey,
        serialNumber: ByteArray,
        notBeforeEpochSec: Long,
        notAfterEpochSec: Long,
        sign: suspend (digest: ByteArray) -> ByteArray
    ): ByteArray {
        require(commonName.isNotBlank() && commonName.length <= 64) { "Invalid common name" }
        require(notAfterEpochSec > notBeforeEpochSec) { "notAfter must be after notBefore" }

        val algorithm = publicKey.algorithm
        val signatureAlgorithm = signatureAlgorithm(algorithm)
        val name = name(commonName)
        val basicConstraints = DerWriter.sequence(
            DerWriter.sequence(
                DerWriter.oid(derBytes(0x55, 0x1d, 0x13)),
                DerWriter.tlv(0x01, derBytes(0xff.toByte())),
                DerWriter.tlv(0x04, DerWriter.sequence())
            )
        )
        val tbs = DerWriter.sequence(
            DerWriter.tlv(0xa0, DerWriter.unsignedInteger(derBytes(2))),
            DerWriter.unsignedInteger(serialNumber),
            signatureAlgorithm,
            name,
            DerWriter.sequence(DerWriter.time(notBeforeEpochSec), DerWriter.time(notAfterEpochSec)),
            name,
            subjectPublicKeyInfo(publicKey),
            DerWriter.tlv(0xa3, basicConstraints)
        )
        return signAndWrap(algorithm, tbs, signatureAlgorithm, sign)
    }

    /** DER of a PKCS#10 certification request with subject CN=[commonName] and no attributes. */
    suspend fun certificationRequest(
        commonName: String,
        publicKey: PivPublicKey,
        sign: suspend (digest: ByteArray) -> ByteArray
    ): ByteArray {
        require(commonName.isNotBlank() && commonName.length <= 64) { "Invalid common name" }
        val info = DerWriter.sequence(
            DerWriter.unsignedInteger(derBytes(0)),
            name(commonName),
            subjectPublicKeyInfo(publicKey),
            DerWriter.tlv(0xa0)
        )
        return signAndWrap(publicKey.algorithm, info, signatureAlgorithm(publicKey.algorithm), sign)
    }

    /** True if the X.509 [certificate] (DER) was issued for [publicKey]. */
    fun isFor(certificate: ByteArray, publicKey: PivPublicKey): Boolean =
        CertificateFactory.getInstance("X.509").generateCertificate(certificate.inputStream())
            .publicKey.encoded.contentEquals(subjectPublicKeyInfo(publicKey))

    private suspend fun signAndWrap(
        algorithm: PivAlgorithm,
        content: ByteArray,
        signatureAlgorithm: ByteArray,
        sign: suspend (digest: ByteArray) -> ByteArray
    ): ByteArray {
        val digest = MessageDigest.getInstance(if (algorithm == PivAlgorithm.P384) "SHA-384" else "SHA-256")
            .digest(content)
        return DerWriter.sequence(content, signatureAlgorithm, DerWriter.bitString(sign(digest)))
    }

    private fun signatureAlgorithm(algorithm: PivAlgorithm): ByteArray = when (algorithm) {
        PivAlgorithm.P256 -> DerWriter.sequence(DerWriter.oid(derBytes(0x2a, 0x86, 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x02)))
        PivAlgorithm.P384 -> DerWriter.sequence(DerWriter.oid(derBytes(0x2a, 0x86, 0x48, 0xce.toByte(), 0x3d, 0x04, 0x03, 0x03)))
        PivAlgorithm.RSA2048 -> DerWriter.sequence(
            DerWriter.oid(derBytes(0x2a, 0x86, 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x0b)),
            DerWriter.tlv(0x05)
        )
    }

    private fun name(commonName: String): ByteArray = DerWriter.sequence(
        DerWriter.tlv(
            0x31,
            DerWriter.sequence(
                DerWriter.oid(derBytes(0x55, 0x04, 0x03)),
                DerWriter.utf8String(commonName)
            )
        )
    )

    private fun subjectPublicKeyInfo(publicKey: PivPublicKey): ByteArray = when (publicKey.algorithm) {
        PivAlgorithm.P256 -> ecSubjectPublicKeyInfo(
            derBytes(0x2a, 0x86, 0x48, 0xce.toByte(), 0x3d, 0x03, 0x01, 0x07), publicKey.bytes
        )
        PivAlgorithm.P384 -> ecSubjectPublicKeyInfo(
            derBytes(0x2b, 0x81.toByte(), 0x04, 0x00, 0x22), publicKey.bytes
        )
        PivAlgorithm.RSA2048 -> DerWriter.sequence(
            DerWriter.sequence(
                DerWriter.oid(derBytes(0x2a, 0x86, 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x01)),
                DerWriter.tlv(0x05)
            ),
            DerWriter.bitString(
                DerWriter.sequence(
                    DerWriter.unsignedInteger(publicKey.bytes),
                    DerWriter.unsignedInteger(derBytes(1, 0, 1))
                )
            )
        )
    }

    private fun ecSubjectPublicKeyInfo(curve: ByteArray, point: ByteArray): ByteArray = DerWriter.sequence(
        DerWriter.sequence(
            DerWriter.oid(derBytes(0x2a, 0x86, 0x48, 0xce.toByte(), 0x3d, 0x02, 0x01)),
            DerWriter.oid(curve)
        ),
        DerWriter.bitString(point)
    )

    private fun derBytes(vararg bytes: Number): ByteArray = ByteArray(bytes.size) { bytes[it].toByte() }
}
