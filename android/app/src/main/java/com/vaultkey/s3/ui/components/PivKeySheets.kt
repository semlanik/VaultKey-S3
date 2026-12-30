package com.vaultkey.s3.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.unit.dp
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivSlot

@Composable
fun PivGenerateSheet(
    slot: PivSlot,
    replacesKey: Boolean,
    isBusy: Boolean,
    waitingForBoot: Boolean,
    errorText: String?,
    onSubmit: (algorithm: PivAlgorithm, touch: Boolean) -> Unit,
    onDismiss: () -> Unit
) {
    var selectedAlgorithm by remember { mutableStateOf(PivAlgorithm.P256) }
    var requireBoot by remember { mutableStateOf(false) }
    var replaceKey by remember { mutableStateOf(false) }

    val canSubmit = !isBusy && (!replacesKey || replaceKey)
    val warning = if (replacesKey) {
        "This replaces the current key and deletes its certificate. " +
            "Data encrypted for the old key can no longer be read."
    } else {
        null
    }

    PivSheetFrame(
        title = "Generate key in ${slot.wireValue.uppercase()}",
        errorText = errorText,
        warningText = warning,
        isBusy = isBusy,
        waitingForBoot = waitingForBoot,
        submitLabel = "Generate key",
        submitEnabled = canSubmit,
        submitTag = "piv_generate_submit_button",
        submitAction = { onSubmit(selectedAlgorithm, requireBoot) },
        dismissAction = onDismiss
    ) {
        PivAlgorithm.entries.forEach { algorithm ->
            val selected = selectedAlgorithm == algorithm
            Surface(
                shape = RoundedCornerShape(10.dp),
                color = if (selected) {
                    MaterialTheme.colorScheme.primaryContainer
                } else {
                    MaterialTheme.colorScheme.surfaceContainerHigh
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .selectable(selected, enabled = !isBusy, role = Role.RadioButton) { selectedAlgorithm = algorithm }
                    .testTag("piv_generate_algorithm_${algorithm.wireValue}")
            ) {
                Column(modifier = Modifier.padding(12.dp)) {
                    Text(
                        text = algorithm.label,
                        style = MaterialTheme.typography.labelLarge,
                        color = if (selected) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        }
                    )
                    if (algorithm == PivAlgorithm.RSA2048) {
                        Text(
                            text = "Takes up to half a minute",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .toggleable(requireBoot, enabled = !isBusy, role = Role.Switch) { requireBoot = it }
                .testTag("piv_generate_require_boot_switch"),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Require BOOT press for each use",
                style = MaterialTheme.typography.bodyLarge,
                modifier = Modifier.weight(1f)
            )
            Switch(
                checked = requireBoot,
                onCheckedChange = null,
                enabled = !isBusy
            )
        }

        if (replacesKey) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .toggleable(replaceKey, enabled = !isBusy, role = Role.Checkbox) { replaceKey = it }
                    .testTag("piv_generate_replace_key_checkbox"),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Checkbox(
                    checked = replaceKey,
                    onCheckedChange = null,
                    enabled = !isBusy,
                    modifier = Modifier.minimumInteractiveComponentSize()
                )
                Text(
                    text = "Replace the current key",
                    style = MaterialTheme.typography.bodyLarge,
                    modifier = Modifier.padding(start = 8.dp)
                )
            }
        }

        Text(
            text = "Press BOOT on the dongle to confirm.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
fun PivCertificateSheet(
    isRequest: Boolean,
    isBusy: Boolean,
    waitingForBoot: Boolean,
    errorText: String?,
    onSubmit: (commonName: String, validityDays: Int) -> Unit,
    onDismiss: () -> Unit
) {
    var commonName by remember { mutableStateOf("") }
    var validityDays by remember { mutableIntStateOf(1095) }

    val trimmedName = commonName.trim()
    val validName = trimmedName.length in 1..64
    val invalidName = commonName.isNotEmpty() && !validName

    PivSheetFrame(
        title = if (isRequest) "Certificate request (CSR)" else "Create certificate",
        errorText = errorText,
        isBusy = isBusy,
        waitingForBoot = waitingForBoot,
        submitLabel = if (isRequest) "Create request" else "Create certificate",
        submitEnabled = !isBusy && validName,
        submitTag = "piv_certificate_submit_button",
        submitAction = { onSubmit(trimmedName, if (isRequest) 0 else validityDays) },
        dismissAction = onDismiss
    ) {
        OutlinedTextField(
            value = commonName,
            onValueChange = { commonName = it },
            enabled = !isBusy,
            label = { Text("Name") },
            singleLine = true,
            isError = invalidName,
            supportingText = if (invalidName) {
                { Text("Enter 1 to 64 characters") }
            } else {
                null
            },
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
            modifier = Modifier
                .fillMaxWidth()
                .testTag("piv_certificate_name_input")
        )

        if (!isRequest) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                listOf(365 to "1 year", 1095 to "3 years", 3650 to "10 years").forEach { (days, label) ->
                    val selected = validityDays == days
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (selected) {
                            MaterialTheme.colorScheme.primaryContainer
                        } else {
                            MaterialTheme.colorScheme.surfaceContainerHigh
                        },
                        modifier = Modifier
                            .weight(1f)
                            .heightIn(min = 48.dp)
                            .selectable(selected, enabled = !isBusy, role = Role.RadioButton) { validityDays = days }
                            .testTag("piv_certificate_validity_${days}_chip")
                    ) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.labelLarge,
                            color = if (selected) {
                                MaterialTheme.colorScheme.onPrimaryContainer
                            } else {
                                MaterialTheme.colorScheme.onSurface
                            },
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
            }
        }

        Text(
            text = "Press BOOT on the dongle to sign.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}
