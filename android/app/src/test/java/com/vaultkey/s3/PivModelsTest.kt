package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivBase64
import com.vaultkey.s3.protocol.PivDeleteRequest
import com.vaultkey.s3.protocol.PivGenerateKeyRequest
import com.vaultkey.s3.protocol.PivGetCertRequest
import com.vaultkey.s3.protocol.PivJobState
import com.vaultkey.s3.protocol.PivPutCertRequest
import com.vaultkey.s3.protocol.PivResetRequest
import com.vaultkey.s3.protocol.PivSetPinRequest
import com.vaultkey.s3.protocol.PivSignRequest
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.PivStatusResponse
import com.vaultkey.s3.protocol.ProtocolJson
import kotlinx.coroutines.ExperimentalCoroutinesApi
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
@OptIn(ExperimentalCoroutinesApi::class)
class PivModelsTest {

    @Test
    fun statusJsonParsesEveryField() {
        val publicKey = ByteArray(65) { it.toByte() }
        val encoded = java.util.Base64.getEncoder().encodeToString(publicKey)
        val json = """{"configured":true,"manageable":true,"pin_retries":4,"puk_retries":3,
            "job":{"state":"running","slot":"9c"},"slots":[
            {"slot":"9a","alg":"p256","touch":true,"has_cert":true,"cert_len":700,"pubkey":"$encoded"},
            {"slot":"9c","alg":null},{"slot":"9d","alg":"rsa2048"}]}"""
        val status = ProtocolJson.fromJsonBytes<PivStatusResponse>(json.toByteArray())

        assertTrue(status.configured)
        assertTrue(status.manageable)
        assertEquals(4, status.pinRetries)
        assertEquals(3, status.pukRetries)
        assertEquals("running", status.job.state)
        assertEquals("9c", status.job.slot)
        assertEquals(PivJobState.RUNNING, status.job.parsedState)
        assertEquals(3, status.slots.size)
        val authentication = status.slots[0]
        assertEquals("9a", authentication.slot)
        assertEquals("p256", authentication.alg)
        assertTrue(authentication.touch)
        assertTrue(authentication.hasCert)
        assertEquals(700, authentication.certLen)
        assertEquals(encoded, authentication.pubkey)
        assertEquals(PivSlot.AUTHENTICATION, authentication.parsedSlot)
        assertEquals(PivAlgorithm.P256, authentication.parsedAlgorithm)
        assertArrayEquals(publicKey, authentication.publicKeyBytes())
        assertNull(status.slots[1].alg)
        assertNull(status.slots[1].parsedAlgorithm)
        assertNull(status.slots[1].publicKeyBytes())
        assertEquals(PivAlgorithm.RSA2048, status.slots[2].parsedAlgorithm)
        assertEquals(status.slots[1], status.slot(PivSlot.SIGNATURE))
    }

    @Test
    fun unknownAndMissingFieldsAreAccepted() {
        val status = ProtocolJson.fromJsonBytes<PivStatusResponse>(
            """{"unknown":1,"job":{"state":"mystery"},"slots":[{"slot":"9f","extra":true}]}""".toByteArray()
        )
        assertEquals(PivJobState.IDLE, status.job.parsedState)
        assertNull(status.slots.single().parsedSlot)
        assertEquals(false, status.configured)
        assertEquals(0, status.pinRetries)
    }

    @Test
    fun requestsSerializeExactlyTheirFields() {
        assertJson(PivSetPinRequest(newPin = "1234", newPuk = "12345678"), mapOf("new_pin" to "1234", "new_puk" to "12345678"))
        assertJson(PivSetPinRequest(masterPassword = "old", newPin = "1234"), mapOf("master_password" to "old", "new_pin" to "1234"))
        assertJson(PivGenerateKeyRequest("9c", "p256", true, true), mapOf("slot" to "9c", "alg" to "p256", "touch" to true, "overwrite" to true))
        assertJson(PivSignRequest("9c", "abcd"), mapOf("slot" to "9c", "digest" to "abcd"))
        assertJson(PivPutCertRequest("9a", 2, 10, "data"), mapOf("slot" to "9a", "offset" to 2, "total" to 10, "data" to "data"))
        assertJson(PivGetCertRequest("9a", 4), mapOf("slot" to "9a", "offset" to 4))
        assertJson(PivDeleteRequest("9d", true, false), mapOf("slot" to "9d", "key" to true, "cert" to false))
        assertJson(PivResetRequest("secret"), mapOf("master_password" to "secret"))
    }

    @Test
    fun base64RoundTripsAndMatchesJava() {
        listOf(0, 1, 2, 3, 1024).forEach { size ->
            val bytes = ByteArray(size) { (it and 0xff).toByte() }
            val encoded = PivBase64.encode(bytes)
            assertEquals(java.util.Base64.getEncoder().encodeToString(bytes), encoded)
            assertArrayEquals(bytes, PivBase64.decode(encoded))
        }
    }

    @Test(expected = IllegalArgumentException::class)
    fun invalidBase64IsRejected() {
        PivBase64.decode("***")
    }

    @Test
    fun enumWireValuesRoundTrip() {
        PivSlot.entries.forEach { assertEquals(it, PivSlot.fromWire(it.wireValue)) }
        PivAlgorithm.entries.forEach { assertEquals(it, PivAlgorithm.fromWire(it.wireValue)) }
        assertNull(PivSlot.fromWire(null))
        assertNull(PivAlgorithm.fromWire(null))
    }

    private fun assertJson(value: Any, expected: Map<String, Any?>) {
        val json = JSONObject(ProtocolJson.toJsonBytes(value).toString(Charsets.UTF_8))
        assertEquals(expected.keys, json.keys().asSequence().toSet())
        expected.forEach { (key, expectedValue) -> assertEquals(expectedValue, json.get(key)) }
    }
}
