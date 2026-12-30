package com.vaultkey.s3

import android.app.Activity
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.net.Uri
import android.os.Build
import android.os.Looper
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.transport.MockDongleTransport
import com.vaultkey.s3.ui.PivUiState
import com.vaultkey.s3.ui.PivViewModel
import com.vaultkey.s3.ui.screens.PivScreen
import com.vaultkey.s3.ui.theme.VaultKeyTheme
import java.io.ByteArrayOutputStream
import java.io.File
import java.time.Duration
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import org.robolectric.shadows.ShadowActivity

/** The PIV screen on the simulated dongle, with the real session, framing and keys. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE], qualifiers = "w411dp-h891dp-xhdpi")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class PivScreenTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private val manager = (RuntimeEnvironment.getApplication() as VaultKeyApplication).sessionManager
    private val viewModel = PivViewModel(manager, pollIntervalMs = 20)

    @Before fun connect() = runBlocking {
        manager.connectWithTransport(MockDongleTransport(simulatedTouchDelayMs = 20))
        manager.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        Unit
    }

    @After fun disconnect() = runBlocking { manager.disconnect() }

    private fun show(darkTheme: Boolean) = compose.setContent {
        VaultKeyTheme(darkTheme) {
            Surface(color = MaterialTheme.colorScheme.background) { PivScreen(viewModel, {}, {}, {}, {}, {}) }
        }
    }

    /** Set SHOTS to a directory to look at the screen. */
    private fun shot(name: String) {
        System.getenv("SHOTS")?.let { dir ->
            compose.runOnIdle {
                val view = compose.activity.window.decorView
                val bitmap = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
                view.draw(Canvas(bitmap))
                File(dir, "$name.png").outputStream().use { bitmap.compress(Bitmap.CompressFormat.PNG, 90, it) }
            }
        }
    }

    private fun enter(tag: String, text: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo().performTextReplacement(text)
    }

    private fun submitPinSheet() {
        compose.onNodeWithTag("piv_pin_submit_button").performScrollTo().performClick()
    }

    private fun waitForTag(tag: String) = compose.waitUntil(15_000) {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
    }

    private fun waitForText(text: String) = compose.waitUntil(15_000) {
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
    }

    @Test fun firmwareWithoutPivIsExplained() {
        val transport = connectWithoutPiv()
        show(darkTheme = false)
        waitForText("No smart card on this dongle")
        assertEquals(listOf(Opcode.CMD_LIST_ENTRIES), transport.requests.map { it.first })
    }

    @Test fun nothingIsLeftFromThePreviousDongle() {
        viewModel.setup("123456", "12345678")
        show(darkTheme = false)
        waitForText("PIV is ready")
        connectWithoutPiv()
        waitForText("No smart card on this dongle")
        compose.waitUntil(15_000) { compose.onAllNodesWithText("PIV is ready").fetchSemanticsNodes().isEmpty() }

        runBlocking { connect() }
        waitForTag("piv_setup")
        compose.onNodeWithTag("piv_setup").performClick()
        waitForTag("piv_pin_input")
        connectWithoutPiv()
        compose.waitUntil(15_000) { compose.onAllNodesWithTag("piv_pin_input").fetchSemanticsNodes().isEmpty() }
        compose.runOnIdle { assertNull(viewModel.uiState.value.sheet) }
    }

    private fun connectWithoutPiv() = ScriptedDongleTransport().also {
        it.helloFeatures = ByteArray(4)
        it.reply(StatusCode.OK, """{"entries":[]}""")
        runBlocking { manager.connectWithTransport(it) }
    }

    @Test fun keyAndCertificateLifeCycle() {
        show(darkTheme = true)
        waitForTag("piv_setup")
        shot("1-not-set-up")
        compose.onNodeWithTag("piv_setup").performClick()
        listOf("piv_pin_input" to "123456", "piv_puk_input" to "12345678").forEach { (tag, value) ->
            enter(tag, value)
            enter(tag.replace("_input", "_confirm_input"), value)
        }
        submitPinSheet()
        waitForText("PIV is ready")
        shot("2-ready")

        compose.onNodeWithTag("piv_9a_generate").performScrollTo().performClick()
        waitForTag("piv_generate_submit_button")
        compose.onNodeWithTag("piv_generate_submit_button").performScrollTo().performClick()
        waitForText("Key generated")
        compose.onNodeWithTag("piv_9a_create_certificate").performScrollTo().performClick()
        waitForTag("piv_certificate_name_input")
        compose.onNodeWithTag("piv_certificate_name_input").performTextInput("Test User")
        compose.onNodeWithTag("piv_certificate_submit_button").performScrollTo().performClick()
        waitForText("Certificate stored")
        waitForTag("piv_9a_export_certificate")
        shot("3-certificate")

        compose.onNodeWithTag("piv_9a_more").performScrollTo().performClick()
        compose.onNodeWithTag("piv_9a_delete_key").performClick()
        compose.onNodeWithTag("piv_delete_confirm").performClick()
        waitForText("Key deleted")
        compose.onNodeWithTag("piv_9a_generate").performScrollTo().assertIsDisplayed()
        assertEquals(false, manager.session.value.pivStatus?.slot(PivSlot.AUTHENTICATION)?.hasCert)
        shot("4-deleted")
    }

    @Test fun wrongMasterPasswordStaysInTheSheet() {
        viewModel.setup("123456", "12345678")
        show(darkTheme = true)
        waitForTag("piv_change_pin")
        compose.onNodeWithTag("piv_change_pin").performClick()
        enter("piv_master_input", "wrong")
        enter("piv_pin_input", "654321")
        enter("piv_pin_confirm_input", "654321")
        submitPinSheet()
        waitForText("Incorrect master password.")
        enter("piv_master_input", MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        submitPinSheet()
        waitForText("PIN changed")
        compose.onNodeWithTag("piv_pin_submit_button").assertDoesNotExist()
    }

    @Test fun eraseForgetsTheCard() {
        viewModel.setup("123456", "12345678")
        show(darkTheme = true)
        waitForTag("piv_reset")
        compose.onNodeWithTag("piv_reset").performScrollTo().performClick()
        enter("piv_master_input", MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        submitPinSheet()
        waitForText("PIV erased")
        compose.onNodeWithTag("piv_setup").assertIsDisplayed()
    }

    @Test fun lockedVaultHidesTheCard() {
        viewModel.setup("123456", "12345678")
        show(darkTheme = false)
        waitForTag("piv_slot_9a")
        shot("5-light")
        runBlocking { manager.lock() }
        waitForText("Vault is locked")
        compose.onNodeWithTag("piv_slot_9a").assertDoesNotExist()
        shot("6-locked")
    }

    /** The key generation poll waits on the main looper, whose clock stands still unless a test moves it. */
    private fun advanceClock() = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(20))

    /** Starts an action and returns the state when it is over: a busy view model ignores new ones. */
    private fun act(action: () -> Unit): PivUiState {
        fun waitUntilIdle() = compose.waitUntil(15_000) {
            advanceClock()
            compose.onAllNodesWithTag("piv_back").fetchSemanticsNodes()
            viewModel.uiState.value.busyText == null
        }
        waitUntilIdle()
        compose.runOnIdle(action)
        waitUntilIdle()
        return viewModel.uiState.value
    }

    @Test fun certificateOfAnotherKeyIsRefused() {
        show(darkTheme = true)
        waitForTag("piv_setup")
        act { viewModel.setup("123456", "12345678") }
        val algorithms = listOf(PivSlot.AUTHENTICATION to PivAlgorithm.P256, PivSlot.SIGNATURE to PivAlgorithm.RSA2048, PivSlot.KEY_MANAGEMENT to PivAlgorithm.P384)
        val certificates = algorithms.map { (slot, algorithm) ->
            act { viewModel.generateKey(slot, algorithm, touch = false, overwrite = false) }
            act { viewModel.createCertificate(slot, "Test User", 365) }
            val pem = act { viewModel.exportCertificate(slot) }.export!!.pem
            act { viewModel.cancelExport() }
            slot to pem
        }
        certificates.forEach { (slot, _) ->
            certificates.forEach { (owner, pem) ->
                val state = act { viewModel.importCertificate(slot) { pem.byteInputStream() } }
                if (owner == slot) {
                    assertEquals("Certificate imported", state.message)
                } else {
                    assertEquals("This certificate belongs to a different key, not to the one in ${slot.wireValue.uppercase()}.", state.error)
                }
            }
        }
    }

    @Test @Config(qualifiers = "w411dp-h500dp-xhdpi") fun messageIsVisibleBesideTheLastSlot() {
        show(darkTheme = true)
        waitForTag("piv_setup")
        act { viewModel.setup("123456", "12345678") }
        compose.onNodeWithTag("piv_9d_generate").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("PIV is ready").assertIsDisplayed()
    }

    private fun waitForMessage(text: String) = compose.waitUntil(15_000) {
        advanceClock()
        compose.onAllNodesWithText(text).fetchSemanticsNodes().isNotEmpty()
    }

    /** One place for this call: saved state is found again by its position in the code. */
    private fun showIn(activity: ComponentActivity) = activity.setContent { PivScreen(viewModel, {}, {}, {}, {}, {}) }

    /** The activity is recreated behind the open picker, and the result arrives with the first composition. */
    @Test fun rotationDoesNotOpenTheExportPickerAgain() {
        val scenario = compose.activityRule.scenario
        scenario.onActivity { showIn(it) }
        waitForTag("piv_setup")     // The first refresh is over: a busy view model ignores new actions
        viewModel.setup("123456", "12345678")
        waitForMessage("PIV is ready")
        viewModel.generateKey(PivSlot.AUTHENTICATION, PivAlgorithm.P256, touch = false, overwrite = false)
        waitForMessage("Key generated")
        viewModel.createCertificate(PivSlot.AUTHENTICATION, "Test User", 365)
        waitForTag("piv_9a_export_certificate")
        viewModel.exportCertificate(PivSlot.AUTHENTICATION)
        var picker: ShadowActivity.IntentForResult? = null
        compose.waitUntil(15_000) {
            compose.onAllNodesWithTag("piv_9a_more").fetchSemanticsNodes()
            picker = picker ?: shadowOf(compose.activity).nextStartedActivityForResult
            picker != null
        }

        scenario.recreate()
        val file = Uri.parse("content://test/piv-9a.pem")
        val saved = ByteArrayOutputStream()
        shadowOf(RuntimeEnvironment.getApplication().contentResolver).registerOutputStream(file, saved)
        scenario.onActivity {
            it.activityResultRegistry.dispatchResult(picker!!.requestCode, Activity.RESULT_OK, Intent().setData(file))
            showIn(it)
        }
        waitForMessage("File saved")
        compose.waitForIdle()
        assertTrue(saved.toString().startsWith("-----BEGIN CERTIFICATE-----"))
        scenario.onActivity { assertNull(shadowOf(it).nextStartedActivityForResult) }
    }
}
