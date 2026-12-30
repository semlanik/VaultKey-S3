package com.vaultkey.s3.protocol

import com.squareup.moshi.Json
import com.squareup.moshi.JsonClass
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.toByteString

/** PIV key slots offered by the dongle, with their standard purpose. */
enum class PivSlot(val wireValue: String) {
    AUTHENTICATION("9a"),
    SIGNATURE("9c"),
    KEY_MANAGEMENT("9d");

    companion object {
        fun fromWire(value: String?): PivSlot? = entries.firstOrNull { it.wireValue == value }
    }
}

enum class PivAlgorithm(val wireValue: String, val label: String) {
    P256("p256", "ECC P-256"),
    P384("p384", "ECC P-384"),
    RSA2048("rsa2048", "RSA 2048");

    companion object {
        fun fromWire(value: String?): PivAlgorithm? = entries.firstOrNull { it.wireValue == value }
    }
}

enum class PivJobState(val wireValue: String) {
    IDLE("idle"),
    RUNNING("running"),
    DONE("done"),
    FAILED("failed");

    companion object {
        fun fromWire(value: String?): PivJobState = entries.firstOrNull { it.wireValue == value } ?: IDLE
    }
}

/** Standard base64 with padding, as used in every PIV command body. */
object PivBase64 {
    fun encode(bytes: ByteArray): String = bytes.toByteString().base64()

    fun decode(text: String): ByteArray =
        requireNotNull(text.decodeBase64()) { "Invalid base64 in PIV response" }.toByteArray()
}

@JsonClass(generateAdapter = true)
data class PivJob(
    @Json(name = "state") val state: String = PivJobState.IDLE.wireValue,
    @Json(name = "slot") val slot: String? = null
) {
    val parsedState: PivJobState
        get() = PivJobState.fromWire(state)
}

/** One entry of PIV_GET_STATUS. [alg] is null for an empty slot. */
@JsonClass(generateAdapter = true)
data class PivSlotStatus(
    @Json(name = "slot") val slot: String,
    @Json(name = "alg") val alg: String? = null,
    @Json(name = "touch") val touch: Boolean = false,
    @Json(name = "has_cert") val hasCert: Boolean = false,
    @Json(name = "cert_len") val certLen: Int = 0,
    @Json(name = "pubkey") val pubkey: String? = null
) {
    val parsedSlot: PivSlot?
        get() = PivSlot.fromWire(slot)

    val parsedAlgorithm: PivAlgorithm?
        get() = PivAlgorithm.fromWire(alg)

    /** EC: 04 || X || Y. RSA: 256-byte big-endian modulus; the exponent is always 65537. */
    fun publicKeyBytes(): ByteArray? = pubkey?.let(PivBase64::decode)
}

@JsonClass(generateAdapter = true)
data class PivStatusResponse(
    @Json(name = "configured") val configured: Boolean = false,
    @Json(name = "manageable") val manageable: Boolean = false,
    @Json(name = "pin_retries") val pinRetries: Int = 0,
    @Json(name = "puk_retries") val pukRetries: Int = 0,
    @Json(name = "job") val job: PivJob = PivJob(),
    @Json(name = "slots") val slots: List<PivSlotStatus> = emptyList()
) {
    fun slot(slot: PivSlot): PivSlotStatus? = slots.firstOrNull { it.parsedSlot == slot }
}

@JsonClass(generateAdapter = true)
data class PivSetPinRequest(
    @Json(name = "master_password") val masterPassword: String? = null,
    @Json(name = "new_pin") val newPin: String? = null,
    @Json(name = "new_puk") val newPuk: String? = null
)

@JsonClass(generateAdapter = true)
data class PivRetriesResponse(
    @Json(name = "pin_retries") val pinRetries: Int = 0,
    @Json(name = "puk_retries") val pukRetries: Int = 0
)

@JsonClass(generateAdapter = true)
data class PivGenerateKeyRequest(
    @Json(name = "slot") val slot: String,
    @Json(name = "alg") val alg: String,
    @Json(name = "touch") val touch: Boolean = false,
    @Json(name = "overwrite") val overwrite: Boolean = false
)

@JsonClass(generateAdapter = true)
data class PivSignRequest(
    @Json(name = "slot") val slot: String,
    @Json(name = "digest") val digest: String
)

@JsonClass(generateAdapter = true)
data class PivSignResponse(
    @Json(name = "signature") val signature: String
)

@JsonClass(generateAdapter = true)
data class PivPutCertRequest(
    @Json(name = "slot") val slot: String,
    @Json(name = "offset") val offset: Int,
    @Json(name = "total") val total: Int,
    @Json(name = "data") val data: String
)

@JsonClass(generateAdapter = true)
data class PivGetCertRequest(
    @Json(name = "slot") val slot: String,
    @Json(name = "offset") val offset: Int
)

@JsonClass(generateAdapter = true)
data class PivGetCertResponse(
    @Json(name = "total") val total: Int,
    @Json(name = "data") val data: String
)

@JsonClass(generateAdapter = true)
data class PivDeleteRequest(
    @Json(name = "slot") val slot: String,
    @Json(name = "key") val key: Boolean,
    @Json(name = "cert") val cert: Boolean
)

@JsonClass(generateAdapter = true)
data class PivResetRequest(
    @Json(name = "master_password") val masterPassword: String
)
