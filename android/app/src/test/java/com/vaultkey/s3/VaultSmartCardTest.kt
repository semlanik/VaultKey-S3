package com.vaultkey.s3

import android.os.Build
import androidx.activity.ComponentActivity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasAnyDescendant
import androidx.compose.ui.test.hasScrollToIndexAction
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.StateRestorationTester
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performScrollToIndex
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.fragment.app.FragmentActivity
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.transport.DongleTransport
import com.vaultkey.s3.transport.MockDongleTransport
import com.vaultkey.s3.ui.PivViewModel
import com.vaultkey.s3.ui.VaultKeyApp
import com.vaultkey.s3.ui.VaultViewModel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

/** The smart card in the Vault tab, in the whole app with the simulated dongle. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE], qualifiers = "w411dp-h891dp-xhdpi")
class VaultSmartCardTest {
    @get:Rule val compose = createAndroidComposeRule<ComponentActivity>()
    private val restoration = StateRestorationTester(compose)
    private val app = RuntimeEnvironment.getApplication() as VaultKeyApplication
    private val manager = app.sessionManager

    /** Not MainActivity: Android's view model factory keeps the application of the first test. */
    @Before fun showApp() {
        val host = Robolectric.buildActivity(FragmentActivity::class.java).get() // Only for the biometric prompt
        val viewModel = VaultViewModel(app)
        val pivViewModel = PivViewModel(manager, pollIntervalMs = 20)
        restoration.setContent { VaultKeyApp(viewModel, pivViewModel, host) }
    }

    @After fun disconnect() = runBlocking { manager.disconnect() }

    private fun connect(transport: DongleTransport) = runBlocking { manager.connectWithTransport(transport) }

    private fun unlock() = runBlocking {
        manager.unlock(MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        manager.refreshEntries()
    }

    private fun openVault() {
        connect(MockDongleTransport(simulatedTouchDelayMs = 20))
        unlock()
        compose.onNodeWithText("Vault").performClick()
        compose.waitUntil(15_000) { compose.onAllNodesWithTag("add_entry_fab").fetchSemanticsNodes().isNotEmpty() }
        compose.waitUntil(15_000) {
            compose.onAllNodesWithTag("add_entry_fab").fetchSemanticsNodes()
            manager.session.value.pivStatus != null
        }
    }

    private fun waitForTag(tag: String) = compose.waitUntil(15_000) {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isNotEmpty()
    }

    private fun waitForNoTag(tag: String) = compose.waitUntil(15_000) {
        compose.onAllNodesWithTag(tag).fetchSemanticsNodes().isEmpty()
    }

    private fun press(tag: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performClick()
    }

    private fun enter(tag: String, text: String) {
        waitForTag(tag)
        compose.onNodeWithTag(tag).performScrollTo().performTextReplacement(text)
    }

    private fun submit() = compose.onNodeWithTag("piv_pin_submit_button").performScrollTo().performClick()

    private fun setUpPiv() {
        press("add_entry_fab")
        waitForTag("add_piv")
        compose.onNodeWithText("Only one allowed").assertIsDisplayed()
        press("add_piv")
        listOf("piv_pin" to "123456", "piv_puk" to "12345678").forEach { (field, value) ->
            enter("${field}_input", value)
            enter("${field}_confirm_input", value)
        }
        submit()
        waitForTag("smart_card_piv")
        waitForNoTag("piv_pin_submit_button")
    }

    @Test fun pivIsAddedOpenedAndErasedInTheVault() {
        openVault()
        compose.onNodeWithTag("smart_card_piv").assertDoesNotExist()
        compose.onNodeWithTag("filter_smart_card_chip").assertDoesNotExist()
        val logins = manager.session.value.entries.size
        compose.onNodeWithText("All ($logins)").assertIsDisplayed()

        setUpPiv()
        compose.onNodeWithText("No keys yet · PIN 5 tries left").assertIsDisplayed()
        compose.onNodeWithText("All (${logins + 1})").assertIsDisplayed()

        press("smart_card_piv")
        waitForTag("piv_reset")
        compose.onNodeWithTag("piv_reset").performScrollTo().performClick()
        enter("piv_master_input", MockDongleTransport.DEFAULT_DEBUG_PASSWORD)
        submit()
        waitForTag("piv_setup")
        press("piv_back")
        waitForTag("add_entry_fab")
        compose.onNodeWithTag("smart_card_piv").assertDoesNotExist()
        compose.onNodeWithText("All ($logins)").assertIsDisplayed()
        press("add_entry_fab")
        waitForTag("add_piv")
    }

    @Test fun pivIsNotInTheMenuOnceItIsAdded() {
        openVault()
        setUpPiv()
        press("add_entry_fab")
        waitForTag("add_login")
        compose.onNodeWithTag("add_piv").assertDoesNotExist()
        compose.onNodeWithText("Smart card").assertDoesNotExist()
        press("add_login")
        waitForTag("editor_title_input")
    }

    @Test fun filterAndSearchFindTheCard() {
        openVault()
        setUpPiv()
        val login = "vault_entry_card_${manager.session.value.entries.first().id}"
        press("filter_smart_card_chip")
        waitForNoTag(login)
        compose.onNodeWithTag("smart_card_piv").assertIsDisplayed()
        press("filter_2fa_chip")
        waitForNoTag("smart_card_piv")
        press("filter_all_chip")
        waitForTag("smart_card_piv")
        compose.onNodeWithTag("vault_search_input").performTextReplacement("windows")
        waitForNoTag(login)
        compose.onNodeWithTag("smart_card_piv").assertIsDisplayed()
        compose.onNodeWithTag("vault_search_input").performTextReplacement("nothing like this")
        waitForNoTag("smart_card_piv")
        compose.onNodeWithText("No matching entries").assertIsDisplayed()
    }

    @Test fun selectionLeavesTheCardOut() {
        openVault()
        setUpPiv()
        val entries = manager.session.value.entries
        compose.onNodeWithTag("vault_entry_card_${entries.first().id}").performTouchInput { longClick() }
        waitForNoTag("smart_card_piv")
        compose.onNodeWithTag("filter_smart_card_chip").assertDoesNotExist()
        compose.onNodeWithText("All (${entries.size})").assertIsDisplayed()
    }

    @Test fun rotationKeepsTheScrollPosition() {
        openVault()
        setUpPiv()
        val login = "vault_entry_card_${manager.session.value.entries.first().id}"
        compose.onNode(hasScrollToIndexAction() and hasAnyDescendant(hasTestTag(login)))
            .performScrollToIndex(1)
            .performSemanticsAction(SemanticsActions.ScrollBy) { it(0f, 100f) }
        waitForNoTag("smart_card_piv")
        restoration.emulateSavedInstanceStateRestore()
        waitForTag(login)
        compose.waitForIdle()
        compose.onNodeWithTag("smart_card_piv").assertDoesNotExist()
    }

    @Test fun unlockingReturnsToTheVaultInsteadOfThePage() {
        openVault()
        setUpPiv()
        press("smart_card_piv")
        waitForTag("piv_back")
        runBlocking { manager.lock() }
        waitForNoTag("piv_back")
        unlock()
        waitForTag("add_entry_fab")
        compose.waitForIdle()
        compose.onNodeWithTag("piv_back").assertDoesNotExist()
    }

    @Test fun lockingClosesTheSetup() {
        openVault()
        press("add_entry_fab")
        press("add_piv")
        waitForTag("piv_pin_input")
        runBlocking { manager.lock() }
        waitForNoTag("piv_pin_input")
        waitForNoTag("add_entry_fab")
        unlock()
        waitForTag("add_entry_fab")
        compose.waitForIdle()
        compose.onNodeWithTag("piv_pin_input").assertDoesNotExist()
    }

    @Test fun loginCanStillBeAdded() {
        openVault()
        press("add_entry_fab")
        press("add_login")
        compose.waitUntil(15_000) { compose.onAllNodesWithText("Title", substring = true).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("add_login").assertDoesNotExist()
    }

    @Test fun withoutASmartCardPlusOpensTheLoginForm() {
        connect(ScriptedDongleTransport().apply {
            helloFeatures = ByteArray(4)
            reply(StatusCode.OK, """{"entries":[]}""")
        })
        compose.onNodeWithText("Vault").performClick()
        waitForTag("add_entry_fab")
        compose.onNodeWithText("Tap + to add your first password or 2FA account.").assertIsDisplayed()
        press("add_entry_fab")
        compose.waitUntil(15_000) { compose.onAllNodesWithText("Title", substring = true).fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithTag("add_login").assertDoesNotExist()
        assertNull(manager.session.value.pivStatus)
    }
}
