package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.protocol.*
import com.vaultkey.s3.transport.MockPivCard
import com.vaultkey.s3.transport.MockPivHost
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.runTest
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.*
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
@OptIn(ExperimentalCoroutinesApi::class)
class MockPivCardTest {
    private val card = MockPivCard()
    private val host = FakeHost()

    @Test fun notConfiguredAndLocked() = runTest {
        assertNull(card.handle(Opcode.CMD_PING, ByteArray(0), host))
        val status = status()
        assertFalse(status.configured)
        assertFalse(status.manageable)
        assertEquals(listOf("9a", "9c", "9d"), status.slots.map { it.slot })
        assertEquals(StatusCode.ERR_NOT_FOUND, generate(PivSlot.AUTHENTICATION, PivAlgorithm.P256).first)
        host.isUnlocked = false
        assertEquals(StatusCode.ERR_LOCKED, card.handle(Opcode.CMD_PIV_GET_STATUS, ByteArray(0), host)!!.first)
        host.isUnlocked = true
    }

    @Test fun setupGenerateAndVerifyEveryAlgorithm() = runTest {
        setup()
        PivAlgorithm.entries.forEachIndexed { index, algorithm ->
            val slot = PivSlot.entries[index]
            assertEquals(StatusCode.OK, generate(slot, algorithm).first)
            assertEquals("running", status().job.state)
            assertEquals("done", status().job.state)
            val reported = status().slot(slot)!!
            val message = "PIV signature test".toByteArray()
            val algorithmName = if (algorithm == PivAlgorithm.P384) "SHA-384" else "SHA-256"
            val digest = MessageDigest.getInstance(algorithmName).digest(message)
            val reply = sign(slot, digest)
            assertEquals(StatusCode.OK, reply.first)
            val signature = PivBase64.decode(ProtocolJson.fromJsonBytes<PivSignResponse>(reply.second).signature)
            val verifier = Signature.getInstance(when (algorithm) {
                PivAlgorithm.P256 -> "SHA256withECDSA"
                PivAlgorithm.P384 -> "SHA384withECDSA"
                PivAlgorithm.RSA2048 -> "SHA256withRSA"
            })
            verifier.initVerify(publicKey(reported, algorithm))
            verifier.update(message)
            assertTrue(verifier.verify(signature))
        }
    }

    @Test fun certificateChunksAndWrongMasterPassword() = runTest {
        setup()
        generate(PivSlot.AUTHENTICATION, PivAlgorithm.P256)
        val der = ByteArray(1500) { (it % 251).toByte() }
        put(PivSlot.AUTHENTICATION, 0, der.copyOfRange(0, 1024), der.size)
        put(PivSlot.AUTHENTICATION, 1024, der.copyOfRange(1024, der.size), der.size)
        val first = getCert(PivSlot.AUTHENTICATION, 0)
        val second = getCert(PivSlot.AUTHENTICATION, 1024)
        assertEquals(der.size, first.total)
        assertArrayEquals(der, PivBase64.decode(first.data) + PivBase64.decode(second.data))
        assertEquals(StatusCode.ERR_INVALID_FORMAT, put(PivSlot.AUTHENTICATION, 1, ByteArray(1), 2).first)
        assertEquals(StatusCode.OK, put(PivSlot.AUTHENTICATION, 0, ByteArray(4), 8).first)
        assertEquals(StatusCode.ERR_INVALID_FORMAT, put(PivSlot.AUTHENTICATION, 5, ByteArray(3), 8).first)
        assertEquals("a wrong offset drops the staging", StatusCode.ERR_INVALID_FORMAT,
            put(PivSlot.AUTHENTICATION, 4, ByteArray(4), 8).first)
        assertEquals(StatusCode.ERR_INVALID_FORMAT, card.handle(Opcode.CMD_PIV_GET_CERT,
            ProtocolJson.toJsonBytes(PivGetCertRequest(PivSlot.AUTHENTICATION.wireValue, der.size)), host)!!.first)
        host.passwordReply = StatusCode.ERR_BAD_PASSWORD to "wrong".toByteArray()
        val reply = card.handle(Opcode.CMD_PIV_SET_PIN,
            ProtocolJson.toJsonBytes(PivSetPinRequest("bad", newPin = "654321")), host)!!
        assertEquals(host.passwordReply, reply)
        host.passwordReply = null
    }

    @Test fun touchCountsAndReset() = runTest {
        setup()
        generate(PivSlot.SIGNATURE, PivAlgorithm.P256)
        put(PivSlot.SIGNATURE, 0, ByteArray(10), 10)
        host.touches = 0
        sign(PivSlot.SIGNATURE, ByteArray(32))
        assertEquals(1, host.touches)
        delete(PivSlot.SIGNATURE, key = false, cert = true)
        assertEquals(1, host.touches)
        delete(PivSlot.SIGNATURE, key = true, cert = false)
        assertEquals(2, host.touches)
        assertEquals(StatusCode.OK, card.handle(Opcode.CMD_PIV_RESET,
            ProtocolJson.toJsonBytes(PivResetRequest("secret")), host)!!.first)
        assertFalse(status().configured)
        assertEquals(3, host.touches)
    }

    private suspend fun setup() {
        val reply = card.handle(Opcode.CMD_PIV_SET_PIN, ProtocolJson.toJsonBytes(
            PivSetPinRequest(newPin = "123456", newPuk = "12345678")), host)!!
        assertEquals(StatusCode.OK, reply.first)
    }

    private suspend fun generate(slot: PivSlot, algorithm: PivAlgorithm) =
        card.handle(Opcode.CMD_PIV_GENERATE_KEY, ProtocolJson.toJsonBytes(
            PivGenerateKeyRequest(slot.wireValue, algorithm.wireValue)), host)!!

    private suspend fun sign(slot: PivSlot, digest: ByteArray) = card.handle(Opcode.CMD_PIV_SIGN,
        ProtocolJson.toJsonBytes(PivSignRequest(slot.wireValue, PivBase64.encode(digest))), host)!!

    private suspend fun put(slot: PivSlot, offset: Int, data: ByteArray, total: Int) =
        card.handle(Opcode.CMD_PIV_PUT_CERT, ProtocolJson.toJsonBytes(
            PivPutCertRequest(slot.wireValue, offset, total, PivBase64.encode(data))), host)!!

    private suspend fun getCert(slot: PivSlot, offset: Int): PivGetCertResponse {
        val reply = card.handle(Opcode.CMD_PIV_GET_CERT,
            ProtocolJson.toJsonBytes(PivGetCertRequest(slot.wireValue, offset)), host)!!
        assertEquals(StatusCode.OK, reply.first)
        return ProtocolJson.fromJsonBytes(reply.second)
    }

    private suspend fun delete(slot: PivSlot, key: Boolean, cert: Boolean) = card.handle(
        Opcode.CMD_PIV_DELETE, ProtocolJson.toJsonBytes(PivDeleteRequest(slot.wireValue, key, cert)), host)!!

    private suspend fun status(): PivStatusResponse {
        val reply = card.handle(Opcode.CMD_PIV_GET_STATUS, ByteArray(0), host)!!
        assertEquals(StatusCode.OK, reply.first)
        return ProtocolJson.fromJsonBytes(reply.second)
    }

    private fun publicKey(status: PivSlotStatus, algorithm: PivAlgorithm) = when (algorithm) {
        PivAlgorithm.RSA2048 -> KeyFactory.getInstance("RSA").generatePublic(
            RSAPublicKeySpec(BigInteger(1, status.publicKeyBytes()!!), BigInteger.valueOf(65537)))
        else -> {
            val bytes = status.publicKeyBytes()!!
            val size = (bytes.size - 1) / 2
            val parameters = java.security.AlgorithmParameters.getInstance("EC").apply {
                init(ECGenParameterSpec(if (algorithm == PivAlgorithm.P256) "secp256r1" else "secp384r1"))
            }.getParameterSpec(ECParameterSpec::class.java)
            KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(
                ECPoint(BigInteger(1, bytes.copyOfRange(1, 1 + size)),
                    BigInteger(1, bytes.copyOfRange(1 + size, bytes.size))), parameters))
        }
    }

    private class FakeHost : MockPivHost {
        override var isUnlocked = true
        var touches = 0
        var passwordReply: Pair<StatusCode, ByteArray>? = null
        override fun verifyMasterPassword(password: String): Pair<StatusCode, ByteArray>? =
            if (password == "secret") null else passwordReply ?: StatusCode.ERR_BAD_PASSWORD to ByteArray(0)
        override suspend fun awaitSimulatedTouch() { touches++ }
    }
}
