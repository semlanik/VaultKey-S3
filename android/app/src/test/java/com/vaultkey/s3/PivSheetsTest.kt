package com.vaultkey.s3

import android.os.Build
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeDown
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.ui.components.PivCertificateSheet
import com.vaultkey.s3.ui.components.PivGenerateSheet
import com.vaultkey.s3.ui.components.PivPinSheet
import com.vaultkey.s3.ui.components.PivPinSheetMode
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowDialog

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE], qualifiers = "w411dp-h891dp-xhdpi")
class PivSheetsTest {
    @get:Rule val compose = createComposeRule()

    @Test fun replacingAKeyNeedsTheCheckbox() {
        var sent: Pair<PivAlgorithm, Boolean>? = null
        compose.setContent {
            PivGenerateSheet(
                slot = PivSlot.SIGNATURE, replacesKey = true, isBusy = false, waitingForBoot = false, errorText = null,
                onSubmit = { algorithm, touch -> sent = algorithm to touch }, onDismiss = {}
            )
        }
        compose.onNodeWithTag("piv_generate_submit_button").assertIsNotEnabled()
        compose.onNodeWithTag("piv_generate_algorithm_p256").assertIsSelected()
        compose.onNodeWithTag("piv_generate_algorithm_p384").performClick().assertIsSelected()
        compose.onNodeWithTag("piv_generate_require_boot_switch").performClick()
        compose.onNodeWithTag("piv_generate_replace_key_checkbox").performClick()
        compose.onNodeWithTag("piv_generate_submit_button").performScrollTo().performClick()
        assertEquals(PivAlgorithm.P384 to true, sent)
    }

    @Test fun replacingAKeyCanBeConfirmedByTappingTheLabel() {
        compose.setContent {
            PivGenerateSheet(
                slot = PivSlot.SIGNATURE, replacesKey = true, isBusy = false, waitingForBoot = false, errorText = null,
                onSubmit = { _, _ -> }, onDismiss = {}
            )
        }
        val submit = compose.onNodeWithTag("piv_generate_submit_button")
        val label = compose.onNodeWithText("Replace the current key")
        label.performScrollTo().performClick()
        submit.assertIsEnabled()
        label.performClick()
        submit.assertIsNotEnabled()
    }

    @Test fun bootPressCanBeRequiredByTappingTheLabel() {
        var sent: Pair<PivAlgorithm, Boolean>? = null
        compose.setContent {
            PivGenerateSheet(
                slot = PivSlot.SIGNATURE, replacesKey = false, isBusy = false, waitingForBoot = false, errorText = null,
                onSubmit = { algorithm, touch -> sent = algorithm to touch }, onDismiss = {}
            )
        }
        compose.onNodeWithText("Require BOOT press for each use").performScrollTo().performClick()
        compose.onNodeWithTag("piv_generate_submit_button").performScrollTo().performClick()
        assertEquals(PivAlgorithm.P256 to true, sent)
    }

    @Test fun nameIsTrimmedAndLimited() {
        var sent: Pair<String, Int>? = null
        compose.setContent {
            PivCertificateSheet(
                isRequest = false, isBusy = false, waitingForBoot = false, errorText = null,
                onSubmit = { name, days -> sent = name to days }, onDismiss = {}
            )
        }
        val name = compose.onNodeWithTag("piv_certificate_name_input")
        compose.onNodeWithTag("piv_certificate_submit_button").assertIsNotEnabled()
        name.performTextInput("a".repeat(65))
        compose.onNodeWithTag("piv_certificate_submit_button").assertIsNotEnabled()
        name.performTextReplacement(" Test User ")
        compose.onNodeWithTag("piv_certificate_submit_button").performScrollTo().performClick()
        assertEquals("Test User" to 1095, sent)
    }

    @Test fun sheetCannotBeSwipedAwayWhileBusy() {
        var busy by mutableStateOf(true)
        var dismissed = 0
        compose.setContent {
            PivCertificateSheet(
                isRequest = true, isBusy = busy, waitingForBoot = false, errorText = null,
                onSubmit = { _, _ -> }, onDismiss = { dismissed++ }
            )
        }
        val title = compose.onNodeWithText("Certificate request (CSR)")
        title.performTouchInput { swipeDown(startY = 0f, endY = 3000f) }
        title.assertIsDisplayed()
        assertEquals(0, dismissed)
        compose.runOnIdle { busy = false }
        title.performTouchInput { swipeDown(startY = 0f, endY = 3000f) }
        compose.waitForIdle()
        assertEquals(1, dismissed)
    }

    @Test fun erasingWarnsAboutTheComputer() {
        compose.setContent {
            PivPinSheet(
                mode = PivPinSheetMode.RESET, isBusy = false, waitingForBoot = false, errorText = null,
                onSubmit = { _, _, _ -> }, onDismiss = {}
            )
        }
        compose.onNodeWithText("Windows may lock or sign you out", substring = true).performScrollTo().assertIsDisplayed()
    }

    @Test fun setupNeedsMatchingAsciiPinAndPuk() {
        var sent: List<String>? = null
        compose.setContent {
            PivPinSheet(
                mode = PivPinSheetMode.SETUP, isBusy = false, waitingForBoot = false, errorText = null,
                onSubmit = { master, pin, puk -> sent = listOf(master, pin, puk) }, onDismiss = {}
            )
        }
        fun enter(tag: String, text: String) = compose.onNodeWithTag(tag).performScrollTo().performTextReplacement(text)
        val submit = compose.onNodeWithTag("piv_pin_submit_button")
        enter("piv_pin_input", "\u0661\u0662\u0663\u0664\u0665\u0666")
        enter("piv_pin_confirm_input", "\u0661\u0662\u0663\u0664\u0665\u0666")
        enter("piv_puk_input", "123456789")
        enter("piv_puk_confirm_input", "12345678")
        submit.assertIsNotEnabled()
        enter("piv_pin_input", "123456")
        enter("piv_pin_confirm_input", "123457")
        submit.assertIsNotEnabled()
        enter("piv_pin_confirm_input", "123456")
        submit.performScrollTo().performClick()
        assertEquals(listOf("", "123456", "12345678"), sent)
    }

    @Test fun backClosesTheSheetOnlyWhenIdle() {
        var busy by mutableStateOf(false)
        var dismissed = 0
        compose.setContent {
            PivCertificateSheet(
                isRequest = true, isBusy = busy, waitingForBoot = busy, errorText = null,
                onSubmit = { _, _ -> }, onDismiss = { dismissed++ }
            )
        }
        compose.onNodeWithTag("boot_touch_wait_banner").assertDoesNotExist()
        compose.runOnIdle { busy = true }
        compose.onNodeWithTag("boot_touch_wait_banner").assertExists()
        pressBack()
        compose.onNodeWithText("Certificate request (CSR)").assertIsDisplayed()
        assertEquals(0, dismissed)
        compose.runOnIdle { busy = false }
        pressBack()
        compose.waitForIdle()
        assertEquals(1, dismissed)
    }

    @Suppress("DEPRECATION")
    private fun pressBack() = compose.runOnIdle { ShadowDialog.getLatestDialog().onBackPressed() }
}
