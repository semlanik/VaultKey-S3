package com.vaultkey.s3.ui.components

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.ModalBottomSheetProperties
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SheetState
import androidx.compose.material3.SheetValue
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp

/**
 * Refuses to hide while [isBusy]: a swipe would otherwise hide the sheet, and the error that may follow.
 * Do not check [isBusy] in onDismissRequest as well: ModalBottomSheet keeps the first callback it was given.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun rememberPivSheetState(isBusy: Boolean): SheetState {
    val busy by rememberUpdatedState(isBusy)
    // The function must stay the same object, a new one makes a new sheet state
    val confirmValueChange = remember { { value: SheetValue -> value != SheetValue.Hidden || !busy } }
    return rememberModalBottomSheetState(skipPartiallyExpanded = true, confirmValueChange = confirmValueChange)
}

internal const val BOOT_PROMPT = "Tap BOOT within 10s to confirm."

/** Title, messages, content, action and Cancel: the common part of the PIV sheets. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun PivSheetFrame(
    title: String,
    errorText: String?,
    isBusy: Boolean,
    waitingForBoot: Boolean,
    submitLabel: String,
    submitEnabled: Boolean,
    submitTag: String,
    submitAction: () -> Unit,
    dismissAction: () -> Unit,
    warningText: String? = null,
    isDestructive: Boolean = false,
    content: @Composable ColumnScope.() -> Unit
) {
    ModalBottomSheet(
        onDismissRequest = dismissAction,
        sheetState = rememberPivSheetState(isBusy),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
        properties = ModalBottomSheetProperties(shouldDismissOnBackPress = false)
    ) {
        // The sheet's own Back handling hides it without asking the sheet state, and cannot be switched off while it is open
        BackHandler { if (!isBusy) dismissAction() }
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.headlineSmall,
                maxLines = 1
            )

            if (!errorText.isNullOrBlank()) {
                PivSheetMessage(errorText)
            }
            if (!warningText.isNullOrBlank()) {
                PivSheetMessage(warningText)
            }

            content()

            BootTouchPromptBanner(visible = waitingForBoot, message = BOOT_PROMPT)
            Spacer(Modifier.height(4.dp))
            Button(
                onClick = submitAction,
                enabled = submitEnabled,
                colors = if (isDestructive) {
                    ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError
                    )
                } else {
                    ButtonDefaults.buttonColors()
                },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp)
                    .testTag(submitTag)
            ) {
                Text(submitLabel, maxLines = 1, softWrap = false)
            }

            OutlinedButton(
                onClick = dismissAction,
                enabled = !isBusy,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 48.dp)
                    .testTag("piv_sheet_cancel_button")
            ) {
                Text("Cancel", maxLines = 1, softWrap = false)
            }
        }
    }
}

@Composable
private fun PivSheetMessage(text: String) {
    Surface(
        color = MaterialTheme.colorScheme.errorContainer,
        shape = MaterialTheme.shapes.small,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onErrorContainer,
            modifier = Modifier.padding(12.dp)
        )
    }
}
