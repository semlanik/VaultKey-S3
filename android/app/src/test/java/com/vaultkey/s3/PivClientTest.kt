package com.vaultkey.s3
import android.os.Build
import com.vaultkey.s3.protocol.DongleClient
import com.vaultkey.s3.protocol.DongleProtocolException
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivBase64
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.StatusCode
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
@OptIn(ExperimentalCoroutinesApi::class)
class PivClientTest {
    @Test fun getStatusParsesReplyAndSendsEmptyBody() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        transport.reply(StatusCode.OK, """{"configured":true,"slots":[{"slot":"9d","alg":"p384"}]}""")
        val status = client.pivGetStatus()
        assertTrue(status.configured); assertEquals(PivSlot.KEY_MANAGEMENT, status.slots.single().parsedSlot)
        val text = transport.requests.single().second.toString(Charsets.UTF_8)
        assertEquals(Opcode.CMD_PIV_GET_STATUS, transport.requests.single().first)
        assertTrue(text.isEmpty() || JSONObject(text).length() == 0)
    }
    @Test fun pinCommandsSendExactFieldsAndReturnRetries() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        repeat(3) { transport.reply(StatusCode.OK, """{"pin_retries":5,"puk_retries":3}""") }
        assertEquals(5, client.pivSetup("123456", "12345678").pinRetries)
        assertEquals(3, client.pivSetPin("old", "654321").pukRetries)
        assertEquals(5, client.pivSetPuk("old", "87654321").pinRetries)
        assertBody(transport, 0, Opcode.CMD_PIV_SET_PIN, mapOf("new_pin" to "123456", "new_puk" to "12345678"))
        assertBody(transport, 1, Opcode.CMD_PIV_SET_PIN, mapOf("master_password" to "old", "new_pin" to "654321"))
        assertBody(transport, 2, Opcode.CMD_PIV_SET_PIN, mapOf("master_password" to "old", "new_puk" to "87654321"))
    }
    @Test fun generateKeyAndSignUseWireValues() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        val digest = ByteArray(32) { it.toByte() }; val signature = ByteArray(48) { (it + 1).toByte() }
        transport.reply(StatusCode.OK); transport.reply(StatusCode.OK, """{"signature":"${PivBase64.encode(signature)}"}""")
        client.pivGenerateKey(PivSlot.KEY_MANAGEMENT, PivAlgorithm.P384, true, false)
        assertArrayEquals(signature, client.pivSign(PivSlot.SIGNATURE, digest))
        assertBody(transport, 0, Opcode.CMD_PIV_GENERATE_KEY, mapOf("slot" to "9d", "alg" to "p384", "touch" to true, "overwrite" to false))
        assertBody(transport, 1, Opcode.CMD_PIV_SIGN, mapOf("slot" to "9c", "digest" to PivBase64.encode(digest)))
    }
    @Test fun putCertificateChunksData() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        val der = bytes(2500); repeat(3) { transport.reply(StatusCode.OK) }
        client.pivPutCertificate(PivSlot.AUTHENTICATION, der)
        assertEquals(3, transport.requests.size)
        val chunks = transport.requests.mapIndexed { index, request ->
            assertEquals(Opcode.CMD_PIV_PUT_CERT, request.first); val json = body(transport, index)
            assertEquals(listOf(0, 1024, 2048)[index], json.getInt("offset")); assertEquals(2500, json.getInt("total")); assertEquals("9a", json.getString("slot"))
            PivBase64.decode(json.getString("data"))
        }
        assertEquals(listOf(1024, 1024, 452), chunks.map { it.size }); assertArrayEquals(der, chunks.reduce { a, b -> a + b })
        transport.reply(StatusCode.OK); client.pivPutCertificate(PivSlot.SIGNATURE, bytes(1024))
        assertBody(transport, 3, Opcode.CMD_PIV_PUT_CERT,
            mapOf("slot" to "9c", "offset" to 0, "total" to 1024, "data" to PivBase64.encode(bytes(1024))))
        assertEquals(4, transport.requests.size)
    }
    @Test fun putCertificateRejectsInvalidSizesAndStopsOnError() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        listOf(ByteArray(0), ByteArray(2801)).forEach { der ->
            try { client.pivPutCertificate(PivSlot.AUTHENTICATION, der); fail("Expected IllegalArgumentException") } catch (_: IllegalArgumentException) {}
        }
        assertTrue(transport.requests.isEmpty())
        transport.reply(StatusCode.OK); transport.reply(StatusCode.ERR_INVALID_FORMAT)
        val error = expectProtocolError { client.pivPutCertificate(PivSlot.AUTHENTICATION, bytes(2500)) }
        assertEquals(StatusCode.ERR_INVALID_FORMAT, error.statusCode); assertEquals(2, transport.requests.size)
    }
    @Test fun getCertificateRequestsChunksAndJoinsResult() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        val der = bytes(2500)
        listOf(0 to 1024, 1024 to 1024, 2048 to 452).forEach { (offset, size) ->
            transport.reply(StatusCode.OK, """{"total":2500,"data":"${PivBase64.encode(der.copyOfRange(offset, offset + size))}"}""")
        }
        assertArrayEquals(der, client.pivGetCertificate(PivSlot.AUTHENTICATION))
        assertEquals(3, transport.requests.size)
        listOf(0, 1024, 2048).forEachIndexed { index, offset ->
            assertBody(transport, index, Opcode.CMD_PIV_GET_CERT, mapOf("slot" to "9a", "offset" to offset))
        }
    }
    @Test fun getCertificateAcceptsSingleChunk() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        val der = bytes(700); transport.reply(StatusCode.OK, """{"total":700,"data":"${PivBase64.encode(der)}"}""")
        assertArrayEquals(der, client.pivGetCertificate(PivSlot.AUTHENTICATION)); assertEquals(1, transport.requests.size)
    }
    @Test fun getCertificateRejectsBadDeviceReplies() = runTest {
        suspend fun check(vararg replies: String) {
            val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
            replies.forEach { transport.reply(StatusCode.OK, it) }
            try { client.pivGetCertificate(PivSlot.AUTHENTICATION); fail("Expected device reply failure") }
            catch (_: DongleProtocolException) {} catch (_: IllegalStateException) {}
            assertEquals(replies.size, transport.requests.size)
        }
        check("""{"total":2500,"data":""}""")
        check("""{"total":10,"data":"${PivBase64.encode(bytes(11))}"}""")
        check("""{"total":2500,"data":"${PivBase64.encode(bytes(1024))}"}""", """{"total":2501,"data":"${PivBase64.encode(bytes(1024))}"}""")
        check("""{"total":0,"data":""}"""); check("""{"total":2801,"data":"${PivBase64.encode(bytes(1024))}"}""")
    }
    @Test fun deleteAndResetSendExactFields() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        transport.reply(StatusCode.OK); transport.reply(StatusCode.OK)
        client.pivDelete(PivSlot.SIGNATURE, key = true, cert = false); client.pivReset("pw")
        assertBody(transport, 0, Opcode.CMD_PIV_DELETE, mapOf("slot" to "9c", "key" to true, "cert" to false))
        assertBody(transport, 1, Opcode.CMD_PIV_RESET, mapOf("master_password" to "pw"))
    }
    @Test fun protocolErrorsExposeStatusAndRetryDelay() = runTest {
        val transport = ScriptedDongleTransport(); val client = DongleClient(transport, dispatcher = StandardTestDispatcher(testScheduler)); client.connectAndHandshake()
        transport.reply(StatusCode.ERR_BAD_PASSWORD, """{"retry_after_sec":15}""")
        val pinError = expectProtocolError { client.pivSetPin("bad", "123456") }
        assertEquals(StatusCode.ERR_BAD_PASSWORD, pinError.statusCode); assertEquals(15, pinError.retryAfterSec)
        transport.reply(StatusCode.ERR_BAD_PASSWORD, """{"retry_after_sec":15}""")
        assertEquals(15, expectProtocolError { client.pivReset("bad") }.retryAfterSec)
        transport.reply(StatusCode.ERR_NOT_FOUND)
        assertEquals(StatusCode.ERR_NOT_FOUND, expectProtocolError { client.pivGetCertificate(PivSlot.AUTHENTICATION) }.statusCode)
    }
    private fun bytes(size: Int) = ByteArray(size) { (it % 251).toByte() }
    private fun body(transport: ScriptedDongleTransport, index: Int) = JSONObject(transport.requests[index].second.toString(Charsets.UTF_8))
    private fun assertBody(transport: ScriptedDongleTransport, index: Int, opcode: Opcode, expected: Map<String, Any?>) {
        assertEquals(opcode, transport.requests[index].first)
        val json = body(transport, index); assertEquals(expected.keys, json.keys().asSequence().toSet())
        expected.forEach { (key, value) -> assertEquals(value, json.get(key)) }
    }
    private suspend fun expectProtocolError(block: suspend () -> Unit): DongleProtocolException {
        try { block() } catch (e: DongleProtocolException) { return e }
        fail("Expected DongleProtocolException"); throw AssertionError()
    }
}
