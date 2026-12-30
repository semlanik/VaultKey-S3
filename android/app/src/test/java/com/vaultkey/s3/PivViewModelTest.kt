package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.piv.PemCodec
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivBase64
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.ui.PivSheet
import com.vaultkey.s3.ui.PivUiState
import com.vaultkey.s3.ui.PivViewModel
import com.vaultkey.s3.ui.components.PivPinSheetMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.setMain
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
@OptIn(ExperimentalCoroutinesApi::class)
class PivViewModelTest {
    private val transport = ScriptedDongleTransport()
    private val manager = (RuntimeEnvironment.getApplication() as VaultKeyApplication).sessionManager
    private lateinit var viewModel: PivViewModel

    @Before fun setUp() {
        Dispatchers.setMain(Dispatchers.Default)
        viewModel = PivViewModel(manager, nowEpochSec = { NOW }, pollIntervalMs = 10)
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        runBlocking { manager.connectWithTransport(transport) }
    }

    @After fun tearDown() {
        runBlocking { manager.disconnect() }
        Dispatchers.resetMain()
    }

    @Test fun generationIsPolledUntilItEnds() {
        transport.reply(StatusCode.OK)
        repeat(3) { transport.reply(StatusCode.OK, status("running")) }
        transport.reply(StatusCode.OK, status("done"))
        val state = act { viewModel.generateKey(PivSlot.AUTHENTICATION, PivAlgorithm.RSA2048, touch = false, overwrite = false) }
        assertEquals("Key generated", state.message)
        assertEquals(listOf(Opcode.CMD_PIV_GENERATE_KEY) + List(4) { Opcode.CMD_PIV_GET_STATUS }, pivOpcodes())
    }

    @Test fun failedGenerationIsAnError() {
        transport.reply(StatusCode.OK)
        transport.reply(StatusCode.OK, status("running"))
        transport.reply(StatusCode.OK, status("failed"))
        val state = act { viewModel.generateKey(PivSlot.AUTHENTICATION, PivAlgorithm.P256, touch = false, overwrite = false) }
        assertEquals("Key generation failed. Try again.", state.error)
        assertNull(state.message)
    }

    @Test fun fastGenerationIsReportedToo() {
        val generate = { viewModel.generateKey(PivSlot.AUTHENTICATION, PivAlgorithm.P256, touch = false, overwrite = false) }
        transport.reply(StatusCode.OK)
        transport.reply(StatusCode.OK, status("done"))
        assertEquals("Key generated", act(generate).message)
        transport.reply(StatusCode.OK)
        transport.reply(StatusCode.OK, status("failed"))
        assertEquals("Key generation failed. Try again.", act(generate).error)
    }

    @Test fun refreshDoesNotRepeatAnOldResult() {
        transport.reply(StatusCode.OK, status("failed"))
        assertEquals(PivUiState(), act { viewModel.refresh() })
    }

    @Test fun deletingAKeyDeletesItsCertificate() {
        repeat(2) {
            transport.reply(StatusCode.OK)
            transport.reply(StatusCode.OK, status("idle"))
        }
        act { viewModel.deleteKey(PivSlot.AUTHENTICATION) }
        act { viewModel.deleteCertificate(PivSlot.AUTHENTICATION) }
        val sent = transport.requests.filter { it.first == Opcode.CMD_PIV_DELETE }.map { JSONObject(String(it.second)) }
        assertEquals(listOf(true, false), sent.map { it.getBoolean("key") })
        assertEquals(listOf(true, true), sent.map { it.getBoolean("cert") })
    }

    @Test fun certificateIsSignedByTheDongleAndStored() {
        val keys = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val w = (keys.public as ECPublicKey).w
        val point = byteArrayOf(4) + fixed(w.affineX.toByteArray()) + fixed(w.affineY.toByteArray())
        transport.reply(StatusCode.OK, status("idle", PivBase64.encode(point)))
        act { viewModel.refresh() }
        transport.onRequest = { opcode, body ->
            if (opcode != Opcode.CMD_PIV_SIGN) {
                transport.reply(StatusCode.OK, if (opcode == Opcode.CMD_PIV_GET_STATUS) status("idle") else "")
            } else {
                val signer = Signature.getInstance("NONEwithECDSA").apply { initSign(keys.private) }
                signer.update(PivBase64.decode(JSONObject(body).getString("digest")))
                transport.reply(StatusCode.OK, """{"signature":"${PivBase64.encode(signer.sign())}"}""")
            }
        }
        val state = act { viewModel.createCertificate(PivSlot.AUTHENTICATION, "Test User", validityDays = 365) }
        assertEquals("Certificate stored", state.message)
        val put = transport.requests.single { it.first == Opcode.CMD_PIV_PUT_CERT }.second
        val der = PivBase64.decode(JSONObject(String(put)).getString("data"))
        val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        cert.verify(keys.public)
        assertEquals(NOW * 1000, cert.notBefore.time)
        assertEquals((NOW + 365 * 86_400L) * 1000, cert.notAfter.time)
        assertTrue(cert.serialNumber.signum() > 0)
    }

    @Test fun exportOffersPem() {
        val der = byteArrayOf(0x30, 2, 5, 0)
        transport.reply(StatusCode.OK, """{"total":4,"data":"${PivBase64.encode(der)}"}""")
        val export = checkNotNull(act { viewModel.exportCertificate(PivSlot.SIGNATURE) }.export)
        assertEquals("piv-9c.pem", export.fileName)
        assertArrayEquals(der, PemCodec.decodeCertificate(export.pem.toByteArray()))
        val file = ByteArrayOutputStream()
        val state = act { viewModel.saveExport { file } }
        assertEquals("File saved", state.message)
        assertNull(state.export)
        assertEquals(export.pem, file.toString())
    }

    @Test fun badFileIsRejectedWithoutARequest() {
        assertTrue(act { viewModel.importCertificate(PivSlot.SIGNATURE) { "hello".byteInputStream() } }.error != null)
        assertTrue(pivOpcodes().isEmpty())
    }

    @Test fun largeFileIsRejectedWithoutARequest() {
        val state = act { viewModel.importCertificate(PivSlot.SIGNATURE) { ByteArray(70_000).inputStream() } }
        assertEquals("This file is too large for a certificate", state.error)
        assertTrue(pivOpcodes().isEmpty())
    }

    @Test fun sheetStaysOpenOnAnErrorAndClosesOnSuccess() {
        val sheet = PivSheet.Pin(PivPinSheetMode.RESET)
        viewModel.openSheet(sheet)
        transport.reply(StatusCode.ERR_TOUCH_TIMEOUT)
        assertEquals(sheet, act { viewModel.reset("master") }.sheet)
        transport.reply(StatusCode.OK)
        transport.reply(StatusCode.OK, """{"configured":false}""")
        val state = act { viewModel.reset("master") }
        assertEquals("PIV erased", state.message)
        assertNull(state.sheet)
    }

    @Test fun emptySlotHasNoCertificateRequest() {
        assertEquals("This slot has no key", act { viewModel.createRequest(PivSlot.SIGNATURE, "Test User") }.error)
        assertTrue(pivOpcodes().isEmpty())
    }

    @Test fun missingTouchIsExplained() {
        transport.reply(StatusCode.ERR_TOUCH_TIMEOUT)
        assertEquals("BOOT was not pressed in time.", act { viewModel.reset("master") }.error)
    }

    @Test fun fullStorageIsExplained() {
        val explained = "The dongle's storage is full. Delete logins, passkeys or certificates you no longer need, then try again."
        transport.reply(StatusCode.ERR_NO_SPACE)
        val generate = { viewModel.generateKey(PivSlot.AUTHENTICATION, PivAlgorithm.P256, touch = false, overwrite = false) }
        assertEquals(explained, act(generate).error)
        assertEquals(listOf(Opcode.CMD_PIV_GENERATE_KEY), pivOpcodes())
        transport.reply(StatusCode.ERR_NO_SPACE)
        assertEquals(explained, act { viewModel.setup("123456", "12345678") }.error)
    }

    private fun act(action: () -> Unit): PivUiState {
        action()
        return runBlocking { withTimeout(5_000) { viewModel.uiState.first { it.busyText == null } } }
    }

    private fun pivOpcodes() = transport.requests.map { it.first }.filter { it != Opcode.CMD_LIST_ENTRIES }

    private fun status(job: String, pubkey: String? = null): String {
        val slot = pubkey?.let { """{"slot":"9a","alg":"p256","pubkey":"$it"}""" }.orEmpty()
        return """{"configured":true,"manageable":true,"job":{"state":"$job","slot":"9a"},"slots":[$slot]}"""
    }

    private fun fixed(bytes: ByteArray): ByteArray = ByteArray(32).also {
        val used = bytes.takeLast(32).toByteArray()
        used.copyInto(it, 32 - used.size)
    }

    private companion object {
        const val NOW = 1_800_000_000L
    }
}
