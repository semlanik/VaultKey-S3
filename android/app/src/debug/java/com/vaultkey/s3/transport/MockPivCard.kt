package com.vaultkey.s3.transport

import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivBase64
import com.vaultkey.s3.protocol.PivDeleteRequest
import com.vaultkey.s3.protocol.PivGenerateKeyRequest
import com.vaultkey.s3.protocol.PivGetCertRequest
import com.vaultkey.s3.protocol.PivGetCertResponse
import com.vaultkey.s3.protocol.PivJob
import com.vaultkey.s3.protocol.PivJobState
import com.vaultkey.s3.protocol.PivPutCertRequest
import com.vaultkey.s3.protocol.PivResetRequest
import com.vaultkey.s3.protocol.PivRetriesResponse
import com.vaultkey.s3.protocol.PivSetPinRequest
import com.vaultkey.s3.protocol.PivSignRequest
import com.vaultkey.s3.protocol.PivSignResponse
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.PivSlotStatus
import com.vaultkey.s3.protocol.PivStatusResponse
import com.vaultkey.s3.protocol.ProtocolJson
import com.vaultkey.s3.protocol.StatusCode
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec

/** What the simulated PIV card needs from the simulated dongle. */
interface MockPivHost {
    val isUnlocked: Boolean

    /** Null when correct; otherwise the error reply. Shares the vault's lockout state. */
    fun verifyMasterPassword(password: String): Pair<StatusCode, ByteArray>?

    suspend fun awaitSimulatedTouch()
}

/** Debug-only PIV simulator behind [MockDongleTransport]. */
class MockPivCard {
    private data class SlotState(
        var algorithm: PivAlgorithm? = null,
        var keyPair: KeyPair? = null,
        var certificate: ByteArray? = null,
        var touch: Boolean = false
    )

    private data class Staging(val total: Int, val data: ByteArray)

    private val slots = PivSlot.entries.associateWith { SlotState() }.toMutableMap()
    private val staging = mutableMapOf<PivSlot, Staging>()
    private var configured = false
    private var pinRetries = 0
    private var pukRetries = 0
    private var jobState = PivJobState.IDLE
    private var jobSlot: PivSlot? = null
    private var jobPolls = 0

    /** Null when [opcode] is not a PIV command. */
    suspend fun handle(opcode: Opcode, body: ByteArray, host: MockPivHost): Pair<StatusCode, ByteArray>? {
        if (opcode !in pivOpcodes) return null
        if (!host.isUnlocked) {
            staging.clear()
            return error(StatusCode.ERR_LOCKED)
        }
        return when (opcode) {
            Opcode.CMD_PIV_GET_STATUS -> status()
            Opcode.CMD_PIV_SET_PIN -> setPin(body, host)
            Opcode.CMD_PIV_GENERATE_KEY -> generateKey(body, host)
            Opcode.CMD_PIV_SIGN -> sign(body, host)
            Opcode.CMD_PIV_PUT_CERT -> putCertificate(body)
            Opcode.CMD_PIV_GET_CERT -> getCertificate(body)
            Opcode.CMD_PIV_DELETE -> delete(body, host)
            Opcode.CMD_PIV_RESET -> reset(body, host)
            else -> null
        }
    }

    private fun status(): Pair<StatusCode, ByteArray> {
        val job = nextJobStatus()
        val slotStatuses = PivSlot.entries.map { slot ->
            val state = slots.getValue(slot)
            PivSlotStatus(
                slot = slot.wireValue,
                alg = state.algorithm?.wireValue,
                touch = state.touch,
                hasCert = state.certificate != null,
                certLen = state.certificate?.size ?: 0,
                pubkey = state.keyPair?.let { PivBase64.encode(publicKeyBytes(it, state.algorithm)) }
            )
        }
        return json(
            PivStatusResponse(
                configured = configured,
                manageable = configured,
                pinRetries = pinRetries,
                pukRetries = pukRetries,
                job = job,
                slots = slotStatuses
            )
        )
    }

    private fun nextJobStatus(): PivJob {
        if (jobState != PivJobState.RUNNING) {
            return PivJob(jobState.wireValue, jobSlot?.wireValue)
        }
        if (jobPolls > 0) {
            jobPolls--
            return PivJob(PivJobState.RUNNING.wireValue, jobSlot?.wireValue)
        }
        jobState = PivJobState.DONE
        return PivJob(PivJobState.DONE.wireValue, jobSlot?.wireValue)
    }

    private fun setPin(body: ByteArray, host: MockPivHost): Pair<StatusCode, ByteArray> {
        val request = parse<PivSetPinRequest>(body) ?: return invalid()
        if (!configured) {
            if (request.masterPassword != null || request.newPin == null || request.newPuk == null ||
                !validPin(request.newPin) || !validPuk(request.newPuk)
            ) return invalid()
            configured = true
            pinRetries = 5
            pukRetries = 3
            return json(PivRetriesResponse(pinRetries, pukRetries))
        }
        if (request.masterPassword == null ||
            (request.newPin == null) == (request.newPuk == null)
        ) return invalid()
        host.verifyMasterPassword(request.masterPassword)?.let { return it }
        if (request.newPin != null && !validPin(request.newPin)) return invalid()
        if (request.newPuk != null && !validPuk(request.newPuk)) return invalid()
        return json(PivRetriesResponse(pinRetries, pukRetries))
    }

    private suspend fun generateKey(body: ByteArray, host: MockPivHost): Pair<StatusCode, ByteArray> {
        val request = parse<PivGenerateKeyRequest>(body) ?: return invalid()
        val slot = PivSlot.fromWire(request.slot) ?: return invalid()
        val algorithm = PivAlgorithm.fromWire(request.alg) ?: return invalid()
        if (!configured) return error(StatusCode.ERR_NOT_FOUND)
        val state = slots.getValue(slot)
        if (!request.overwrite && (state.keyPair != null || state.certificate != null)) return invalid()
        host.awaitSimulatedTouch()
        val keyPair = createKeyPair(algorithm)
        state.algorithm = algorithm
        state.keyPair = keyPair
        state.certificate = null
        state.touch = request.touch
        staging.remove(slot)
        jobState = PivJobState.RUNNING
        jobSlot = slot
        jobPolls = 1
        return ok()
    }

    private suspend fun sign(body: ByteArray, host: MockPivHost): Pair<StatusCode, ByteArray> {
        val request = parse<PivSignRequest>(body) ?: return invalid()
        val slot = PivSlot.fromWire(request.slot) ?: return invalid()
        if (!configured) return error(StatusCode.ERR_NOT_FOUND)
        val state = slots.getValue(slot)
        val keyPair = state.keyPair ?: return error(StatusCode.ERR_NOT_FOUND)
        val algorithm = state.algorithm ?: return error(StatusCode.ERR_NOT_FOUND)
        val digest = try {
            PivBase64.decode(request.digest)
        } catch (_: IllegalArgumentException) {
            return invalid()
        }
        val expectedSize = if (algorithm == PivAlgorithm.P384) 48 else 32
        if (digest.size != expectedSize) return invalid()
        host.awaitSimulatedTouch()
        val rsa = algorithm == PivAlgorithm.RSA2048
        val input = if (rsa) sha256DigestInfo + digest else digest
        val signature = Signature.getInstance(if (rsa) "NONEwithRSA" else "NONEwithECDSA").run {
            initSign(keyPair.private)
            update(input)
            sign()
        }
        return json(PivSignResponse(PivBase64.encode(signature)))
    }

    private fun putCertificate(body: ByteArray): Pair<StatusCode, ByteArray> {
        val request = parse<PivPutCertRequest>(body) ?: return invalid()
        val slot = PivSlot.fromWire(request.slot) ?: return invalid()
        if (!configured) return error(StatusCode.ERR_NOT_FOUND)
        if (slots.getValue(slot).keyPair == null) return error(StatusCode.ERR_NOT_FOUND)
        val chunk = try {
            PivBase64.decode(request.data)
        } catch (_: IllegalArgumentException) {
            staging.clear()
            return invalid()
        }
        if (request.total !in 1..2800 || request.offset < 0 || request.offset > request.total ||
            chunk.isEmpty() || chunk.size > 1024 || chunk.size > request.total - request.offset
        ) {
            staging.clear()
            return invalid()
        }
        if (request.offset == 0) {
            staging.clear()
            staging[slot] = Staging(request.total, chunk)
        } else {
            val staged = staging[slot]
            if (staged == null || staged.total != request.total || staged.data.size != request.offset) {
                staging.clear()
                return invalid()
            }
            staging[slot] = Staging(request.total, staged.data + chunk)
        }
        val complete = staging.getValue(slot)
        if (complete.data.size == complete.total) {
            slots.getValue(slot).certificate = complete.data
            staging.remove(slot)
        }
        return ok()
    }

    private fun getCertificate(body: ByteArray): Pair<StatusCode, ByteArray> {
        val request = parse<PivGetCertRequest>(body) ?: return invalid()
        val slot = PivSlot.fromWire(request.slot) ?: return invalid()
        if (!configured) return error(StatusCode.ERR_NOT_FOUND)
        val certificate = slots.getValue(slot).certificate ?: return error(StatusCode.ERR_NOT_FOUND)
        if (request.offset < 0 || request.offset >= certificate.size) return invalid()
        val end = minOf(request.offset + 1024, certificate.size)
        return json(
            PivGetCertResponse(
                total = certificate.size,
                data = PivBase64.encode(certificate.copyOfRange(request.offset, end))
            )
        )
    }

    private suspend fun delete(body: ByteArray, host: MockPivHost): Pair<StatusCode, ByteArray> {
        val request = parse<PivDeleteRequest>(body) ?: return invalid()
        val slot = PivSlot.fromWire(request.slot) ?: return invalid()
        if (!configured) return error(StatusCode.ERR_NOT_FOUND)
        if (!request.key && !request.cert) return invalid()
        val state = slots.getValue(slot)
        if (request.key && state.keyPair == null) return error(StatusCode.ERR_NOT_FOUND)
        if (!request.key && state.certificate == null) return error(StatusCode.ERR_NOT_FOUND)
        if (request.key) host.awaitSimulatedTouch()
        if (request.key) {
            state.keyPair = null
            state.algorithm = null
            state.touch = false
        }
        if (request.cert) state.certificate = null
        staging.remove(slot)
        return ok()
    }

    private suspend fun reset(body: ByteArray, host: MockPivHost): Pair<StatusCode, ByteArray> {
        val request = parse<PivResetRequest>(body) ?: return invalid()
        if (!configured) return error(StatusCode.ERR_NOT_FOUND)
        host.verifyMasterPassword(request.masterPassword)?.let { return it }
        host.awaitSimulatedTouch()
        slots.values.forEach {
            it.algorithm = null
            it.keyPair = null
            it.certificate = null
            it.touch = false
        }
        staging.clear()
        configured = false
        pinRetries = 0
        pukRetries = 0
        jobState = PivJobState.IDLE
        jobSlot = null
        jobPolls = 0
        return ok()
    }

    private fun createKeyPair(algorithm: PivAlgorithm): KeyPair {
        val generator = KeyPairGenerator.getInstance(
            if (algorithm == PivAlgorithm.RSA2048) "RSA" else "EC"
        )
        when (algorithm) {
            PivAlgorithm.P256 -> generator.initialize(ECGenParameterSpec("secp256r1"))
            PivAlgorithm.P384 -> generator.initialize(ECGenParameterSpec("secp384r1"))
            PivAlgorithm.RSA2048 -> generator.initialize(2048)
        }
        return generator.generateKeyPair()
    }

    private fun publicKeyBytes(keyPair: KeyPair, algorithm: PivAlgorithm?): ByteArray {
        val publicKey = keyPair.public
        return when (algorithm) {
            PivAlgorithm.P256, PivAlgorithm.P384 -> {
                val ec = publicKey as ECPublicKey
                val coordinateSize = if (algorithm == PivAlgorithm.P256) 32 else 48
                byteArrayOf(4) + ec.w.affineX.toFixed(coordinateSize) + ec.w.affineY.toFixed(coordinateSize)
            }
            PivAlgorithm.RSA2048 -> (publicKey as RSAPublicKey).modulus.toFixed(256)
            null -> throw IllegalStateException("Missing PIV algorithm")
        }
    }

    private fun BigInteger.toFixed(size: Int): ByteArray {
        val encoded = toByteArray()
        val unsigned = if (encoded.size > 1 && encoded[0] == 0.toByte()) {
            encoded.copyOfRange(1, encoded.size)
        } else encoded
        require(unsigned.size <= size)
        return ByteArray(size - unsigned.size) + unsigned
    }

    private fun validPin(pin: String): Boolean = pin.length in 6..8 && pin.all { it in '0'..'9' }

    private fun validPuk(puk: String): Boolean = puk.length == 8 && puk.all { it in '0'..'9' }

    private inline fun <reified T> parse(body: ByteArray): T? = try {
        ProtocolJson.fromJsonBytes<T>(body)
    } catch (_: Exception) {
        null
    }

    private inline fun <reified T> json(value: T): Pair<StatusCode, ByteArray> =
        StatusCode.OK to ProtocolJson.toJsonBytes(value)

    private fun ok(): Pair<StatusCode, ByteArray> = StatusCode.OK to ByteArray(0)

    private fun invalid(): Pair<StatusCode, ByteArray> = error(StatusCode.ERR_INVALID_FORMAT)

    private fun error(status: StatusCode): Pair<StatusCode, ByteArray> = status to ByteArray(0)

    private companion object {
        val pivOpcodes = setOf(
            Opcode.CMD_PIV_GET_STATUS,
            Opcode.CMD_PIV_SET_PIN,
            Opcode.CMD_PIV_GENERATE_KEY,
            Opcode.CMD_PIV_SIGN,
            Opcode.CMD_PIV_PUT_CERT,
            Opcode.CMD_PIV_GET_CERT,
            Opcode.CMD_PIV_DELETE,
            Opcode.CMD_PIV_RESET
        )

        val sha256DigestInfo = byteArrayOf(
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01,
            0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20
        )
    }
}
