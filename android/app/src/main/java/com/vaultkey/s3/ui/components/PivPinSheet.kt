package com.vaultkey.s3.ui.components

import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp

enum class PivPinSheetMode(val title: String, internal val description: String? = null) {
    SETUP(
        "Set up PIV",
        "The PIN unlocks the smart card on a computer. The PUK resets a blocked PIN: write it down and keep it safe."
    ),
    CHANGE_PIN("Change PIN"),
    CHANGE_PUK("Change PUK"),
    RESET(
        "Erase PIV",
        "Deletes all three keys, their certificates, the PIN and the PUK. Mail and files encrypted with these keys " +
            "can no longer be read. Your logins and passkeys stay.\n\nA computer that uses this card sees it being removed. " +
            "Windows may lock or sign you out, and you can no longer sign in with this card.\n\n" +
            "Press BOOT on the dongle to confirm."
    )
}

@Composable
fun PivPinSheet(
    mode: PivPinSheetMode,
    isBusy: Boolean,
    waitingForBoot: Boolean,
    errorText: String?,
    onSubmit: (masterPassword: String, newPin: String, newPuk: String) -> Unit,
    onDismiss: () -> Unit
) {
    var masterPassword by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var puk by remember { mutableStateOf("") }
    var confirmPuk by remember { mutableStateOf("") }

    val needsMaster = mode != PivPinSheetMode.SETUP
    val needsPin = mode == PivPinSheetMode.SETUP || mode == PivPinSheetMode.CHANGE_PIN
    val needsPuk = mode == PivPinSheetMode.SETUP || mode == PivPinSheetMode.CHANGE_PUK
    val pinValid = pin.length in 6..8
    val pukValid = puk.length == 8
    val pinMismatch = confirmPin.isNotEmpty() && confirmPin != pin
    val pukMismatch = confirmPuk.isNotEmpty() && confirmPuk != puk
    val canSubmit = !isBusy && when (mode) {
        PivPinSheetMode.SETUP -> pinValid && pin == confirmPin && pukValid && puk == confirmPuk
        PivPinSheetMode.CHANGE_PIN -> masterPassword.isNotEmpty() && pinValid && pin == confirmPin
        PivPinSheetMode.CHANGE_PUK -> masterPassword.isNotEmpty() && pukValid && puk == confirmPuk
        PivPinSheetMode.RESET -> masterPassword.isNotEmpty()
    }

    PivSheetFrame(
        title = mode.title,
        errorText = errorText,
        isBusy = isBusy,
        waitingForBoot = waitingForBoot,
        submitLabel = mode.title,
        submitEnabled = canSubmit,
        submitTag = "piv_pin_submit_button",
        submitAction = {
            // Fields that the mode does not show stay empty
            onSubmit(masterPassword, pin, puk)
        },
        dismissAction = onDismiss,
        isDestructive = mode == PivPinSheetMode.RESET
    ) {
        mode.description?.let { text ->
            Text(
                text = text,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        if (needsMaster) {
            SecretField(
                value = masterPassword,
                onValueChange = { masterPassword = it },
                label = "Master password",
                testTag = "piv_master_input",
                enabled = !isBusy,
                imeAction = ImeAction.Next
            )
        }
        if (needsPin) {
            SecretField(
                value = pin,
                onValueChange = { pin = it },
                label = "PIN",
                testTag = "piv_pin_input",
                enabled = !isBusy,
                digitsOnly = true,
                maxLength = 8,
                supportingText = "6 to 8 digits",
                imeAction = ImeAction.Next
            )
            SecretField(
                value = confirmPin,
                onValueChange = { confirmPin = it },
                label = "Repeat PIN",
                testTag = "piv_pin_confirm_input",
                enabled = !isBusy,
                digitsOnly = true,
                maxLength = 8,
                isError = pinMismatch,
                supportingText = if (pinMismatch) "Does not match" else null,
                imeAction = if (needsPuk) ImeAction.Next else ImeAction.Done
            )
        }
        if (needsPuk) {
            SecretField(
                value = puk,
                onValueChange = { puk = it },
                label = "PUK",
                testTag = "piv_puk_input",
                enabled = !isBusy,
                digitsOnly = true,
                maxLength = 8,
                supportingText = "8 digits",
                imeAction = ImeAction.Next
            )
            SecretField(
                value = confirmPuk,
                onValueChange = { confirmPuk = it },
                label = "Repeat PUK",
                testTag = "piv_puk_confirm_input",
                enabled = !isBusy,
                digitsOnly = true,
                maxLength = 8,
                isError = pukMismatch,
                supportingText = if (pukMismatch) "Does not match" else null,
                imeAction = ImeAction.Done
            )
        }
    }
}

@Composable
private fun SecretField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    testTag: String,
    enabled: Boolean,
    imeAction: ImeAction,
    digitsOnly: Boolean = false,
    maxLength: Int = Int.MAX_VALUE,
    isError: Boolean = false,
    supportingText: String? = null
) {
    var show by remember { mutableStateOf(false) }

    OutlinedTextField(
        value = value,
        onValueChange = {
            val filtered = if (digitsOnly) it.filter { ch -> ch in '0'..'9' } else it
            onValueChange(filtered.take(maxLength))
        },
        enabled = enabled,
        label = { Text(label) },
        singleLine = true,
        isError = isError,
        supportingText = supportingText?.let { hint -> { Text(hint) } },
        keyboardOptions = KeyboardOptions(
            keyboardType = if (digitsOnly) KeyboardType.NumberPassword else KeyboardType.Password,
            imeAction = imeAction
        ),
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(
                onClick = { show = !show },
                enabled = enabled,
                modifier = Modifier
                    .size(48.dp)
                    .testTag("${testTag}_visibility")
            ) {
                Icon(
                    imageVector = if (show) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (show) "Hide secret" else "Show secret"
                )
            }
        },
        modifier = Modifier
            .fillMaxWidth()
            .testTag(testTag)
    )
}
