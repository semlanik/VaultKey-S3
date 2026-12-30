package com.vaultkey.s3.ui.screens

import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CreditCard
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.vaultkey.s3.data.VaultSessionSnapshot
import com.vaultkey.s3.protocol.PivJobState
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.PivStatusResponse
import com.vaultkey.s3.ui.PivExport
import com.vaultkey.s3.ui.PivSheet
import com.vaultkey.s3.ui.PivUiState
import com.vaultkey.s3.ui.PivViewModel
import com.vaultkey.s3.ui.components.BOOT_PROMPT
import com.vaultkey.s3.ui.components.BootTouchPromptBanner
import com.vaultkey.s3.ui.components.PivCertificateSheet
import com.vaultkey.s3.ui.components.PivGenerateSheet
import com.vaultkey.s3.ui.components.PivPinSheet
import com.vaultkey.s3.ui.components.PivPinSheetMode
import com.vaultkey.s3.ui.components.SmartCardApp
import com.vaultkey.s3.ui.components.triesText

/** For the vault screen: reads the status after unlocking and shows the setup sheet, so that no page has to open first. */
@Composable
fun PivInVault(viewModel: PivViewModel) {
    val session by viewModel.session.collectAsStateWithLifecycle()
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    LaunchedEffect(session.isLoadingEntries, session.pivSupported) {
        if (!session.isLoadingEntries && session.pivSupported && session.pivStatus == null) viewModel.refresh()
    }
    if (session.pivSupported) ActiveSheet(state, session, viewModel)
}

private data class PendingDelete(val slot: PivSlot, val key: Boolean)

@Composable
fun PivScreen(
    viewModel: PivViewModel,
    onBack: () -> Unit,
    onGoToConnect: () -> Unit,
    onGoToVaultUnlock: () -> Unit,
    onPickerOpened: () -> Unit,
    onPickerClosed: () -> Unit,
    modifier: Modifier = Modifier
) {
    val session by viewModel.session.collectAsStateWithLifecycle()
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    var pendingDelete by remember { mutableStateOf<PendingDelete?>(null) }
    val importCertificate = rememberCertificateImport(viewModel, onPickerOpened, onPickerClosed)
    ExportEffect(state.export, viewModel, onPickerOpened, onPickerClosed)

    BackHandler(onBack = onBack)
    // Opening the screen refreshes it too; this covers unlocking again while it is open
    LaunchedEffect(session.isUnlocked, session.pivSupported) {
        if (!session.isUnlocked || !session.pivSupported) {
            pendingDelete = null
            viewModel.onSessionEnded()
        } else if (session.pivStatus == null) {
            viewModel.refresh()
        }
    }

    Box(modifier = modifier.fillMaxSize(), contentAlignment = Alignment.TopCenter) {
        Column(
            modifier = Modifier
                .widthIn(max = 640.dp)
                .fillMaxSize()
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Header(
                canRefresh = session.isUnlocked && session.pivSupported && state.busyText == null,
                onBack = onBack,
                onRefresh = viewModel::refresh
            )
            // An open sheet shows the error itself
            Messages(state, showError = state.sheet == null, onDismiss = viewModel::clearMessages)
            BootTouchPromptBanner(visible = session.waitingForBootTouch, message = BOOT_PROMPT)
            // Only the cards scroll, so a message is visible whichever slot it is about
            Column(
                modifier = Modifier
                    .weight(1f)
                    .verticalScroll(rememberScrollState())
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                val status = session.pivStatus
                when {
                    !session.isConnected -> PasskeysEmptyCard(
                        icon = Icons.Rounded.CreditCard,
                        title = "No dongle connected",
                        subtitle = "Connect over BLE or USB to manage the smart card.",
                        actionLabel = "Go to Dongle",
                        onAction = onGoToConnect
                    )
                    !session.isUnlocked -> PasskeysEmptyCard(
                        icon = Icons.Rounded.Lock,
                        title = "Vault is locked",
                        subtitle = "Unlock your vault to manage the smart card. On a computer it works with its PIN alone.",
                        actionLabel = "Unlock Vault",
                        onAction = onGoToVaultUnlock
                    )
                    !session.pivSupported -> PasskeysEmptyCard(
                        icon = Icons.Rounded.CreditCard,
                        title = "No smart card on this dongle",
                        subtitle = "Its firmware is older than this feature or was built without it.",
                        actionLabel = "Back",
                        onAction = onBack
                    )
                    status == null -> Unit
                    !status.configured -> SetupCard(enabled = state.busyText == null) {
                        viewModel.openSheet(PivSheet.Pin(PivPinSheetMode.SETUP))
                    }
                    else -> CardContent(
                        status = status,
                        enabled = state.busyText == null,
                        onOpenSheet = viewModel::openSheet,
                        onImport = importCertificate,
                        onExport = viewModel::exportCertificate,
                        onDelete = { pendingDelete = it }
                    )
                }
            }
        }
    }

    if (session.isUnlocked && session.pivSupported) {
        ActiveSheet(state, session, viewModel)
        pendingDelete?.let { target ->
            DeleteDialog(
                target = target,
                onConfirm = {
                    pendingDelete = null
                    if (target.key) viewModel.deleteKey(target.slot) else viewModel.deleteCertificate(target.slot)
                },
                onDismiss = { pendingDelete = null }
            )
        }
    }
}

/** Returns the action that lets the user pick a certificate file for a slot. */
@Composable
private fun rememberCertificateImport(
    viewModel: PivViewModel,
    onPickerOpened: () -> Unit,
    onPickerClosed: () -> Unit
): (PivSlot) -> Unit {
    val resolver = LocalContext.current.applicationContext.contentResolver
    // Saved, because the activity can be recreated while the picker is open
    var slotId by rememberSaveable { mutableStateOf<String?>(null) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        onPickerClosed()
        val slot = PivSlot.fromWire(slotId)
        slotId = null
        if (uri != null && slot != null) {
            viewModel.importCertificate(slot) { resolver.openInputStream(uri) }
        }
    }
    return { slot ->
        slotId = slot.wireValue
        onPickerOpened()
        launcher.launch(arrayOf("*/*"))
    }
}

/** Opens the "save as" picker once for every file the view model offers. */
@Composable
private fun ExportEffect(
    export: PivExport?,
    viewModel: PivViewModel,
    onPickerOpened: () -> Unit,
    onPickerClosed: () -> Unit
) {
    val resolver = LocalContext.current.applicationContext.contentResolver
    val launcher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        onPickerClosed()
        if (uri == null) {
            viewModel.cancelExport()
        } else {
            viewModel.saveExport { resolver.openOutputStream(uri) }
        }
    }
    LaunchedEffect(export) {
        val offered = viewModel.takeExportForPicker() ?: return@LaunchedEffect
        onPickerOpened()
        launcher.launch(offered.fileName)
    }
}

@Composable
private fun Header(canRefresh: Boolean, onBack: () -> Unit, onRefresh: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 4.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        IconButton(onClick = onBack, modifier = Modifier.size(48.dp).testTag("piv_back")) {
            Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "Back to vault")
        }
        Text(
            text = SmartCardApp.PIV.title,
            style = MaterialTheme.typography.titleMedium,
            modifier = Modifier.weight(1f)
        )
        IconButton(
            onClick = onRefresh,
            enabled = canRefresh,
            modifier = Modifier.size(48.dp).testTag("piv_refresh")
        ) {
            Icon(Icons.Rounded.Refresh, contentDescription = "Refresh smart card")
        }
    }
}

@Composable
private fun Messages(state: PivUiState, showError: Boolean, onDismiss: () -> Unit) {
    state.busyText?.let { text ->
        Column(verticalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.testTag("piv_busy")) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            Text(text, style = MaterialTheme.typography.bodySmall)
        }
    }
    val error = state.error.takeIf { showError }
    val text = error ?: state.message ?: return
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = if (error != null) colors.errorContainer else colors.primaryContainer,
        modifier = Modifier
            .fillMaxWidth()
            .testTag(if (error != null) "piv_error" else "piv_message")
    ) {
        Row(modifier = Modifier.padding(start = 12.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(
                text = text,
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier
                    .weight(1f)
                    .padding(vertical = 8.dp)
            )
            IconButton(onClick = onDismiss, modifier = Modifier.size(48.dp)) {
                Icon(Icons.Rounded.Close, contentDescription = "Dismiss message", modifier = Modifier.size(18.dp))
            }
        }
    }
}

@Composable
private fun SetupCard(enabled: Boolean, onSetup: () -> Unit) {
    PivCard {
        Text("Not set up", style = MaterialTheme.typography.titleSmall)
        Text(
            text = "Use the dongle as a smart card for Windows sign-in, SSH, document signing and mail encryption. " +
                "Choose a PIN and a PUK first, then generate keys.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Button(
            onClick = onSetup,
            enabled = enabled,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .testTag("piv_setup")
        ) {
            Text("Set up PIV")
        }
    }
}

@Composable
private fun CardContent(
    status: PivStatusResponse,
    enabled: Boolean,
    onOpenSheet: (PivSheet) -> Unit,
    onImport: (PivSlot) -> Unit,
    onExport: (PivSlot) -> Unit,
    onDelete: (PendingDelete) -> Unit
) {
    val generatingSlot = status.job.slot.takeIf { status.job.parsedState == PivJobState.RUNNING }
    val canChange = enabled && status.manageable && generatingSlot == null

    PinCard(status, canChange) { onOpenSheet(PivSheet.Pin(it)) }
    if (status.manageable) {
        PivSlot.entries.forEach { slot ->
            PivSlotCard(
                slot = slot,
                status = status.slot(slot),
                isGenerating = slot.wireValue == generatingSlot,
                enabled = canChange,
                onGenerate = { onOpenSheet(PivSheet.Generate(slot)) },
                onCreateCertificate = { onOpenSheet(PivSheet.Certificate(slot, isRequest = false)) },
                onCreateRequest = { onOpenSheet(PivSheet.Certificate(slot, isRequest = true)) },
                onImportCertificate = { onImport(slot) },
                onExportCertificate = { onExport(slot) },
                onDeleteCertificate = { onDelete(PendingDelete(slot, key = false)) },
                onDeleteKey = { onDelete(PendingDelete(slot, key = true)) }
            )
        }
    }
    TextButton(
        onClick = { onOpenSheet(PivSheet.Pin(PivPinSheetMode.RESET)) },
        enabled = enabled,
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .testTag("piv_reset")
    ) {
        Text("Erase PIV", color = MaterialTheme.colorScheme.error)
    }
    Text(
        text = "Works on a computer even while the vault is locked. Not part of vault backups.",
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
}

@Composable
private fun PinCard(status: PivStatusResponse, enabled: Boolean, onOpen: (PivPinSheetMode) -> Unit) {
    PivCard {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            MetricTile("PIN", triesText(status.pinRetries), Modifier.weight(1f))
            MetricTile("PUK", triesText(status.pukRetries), Modifier.weight(1f))
        }
        if (!status.manageable) {
            Text(
                text = "This smart card was set up with another vault, for example before a backup was restored. " +
                    "It still works on a computer with its PIN. To manage it here, erase it and set it up again.",
                style = MaterialTheme.typography.bodySmall,
                modifier = Modifier.testTag("piv_not_manageable")
            )
            return@PivCard
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PinButton("Change PIN", "piv_change_pin", enabled, Modifier.weight(1f)) { onOpen(PivPinSheetMode.CHANGE_PIN) }
            PinButton("Change PUK", "piv_change_puk", enabled, Modifier.weight(1f)) { onOpen(PivPinSheetMode.CHANGE_PUK) }
        }
    }
}

@Composable
private fun PinButton(text: String, tag: String, enabled: Boolean, modifier: Modifier, onClick: () -> Unit) {
    FilledTonalButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier
            .heightIn(min = 48.dp)
            .testTag(tag)
    ) {
        Text(text, maxLines = 1)
    }
}

@Composable
private fun PivCard(content: @Composable () -> Unit) {
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.45f)),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            content()
        }
    }
}

@Composable
private fun ActiveSheet(state: PivUiState, session: VaultSessionSnapshot, viewModel: PivViewModel) {
    val isBusy = state.busyText != null
    val waitingForBoot = session.waitingForBootTouch
    val onDismiss = {
        viewModel.closeSheet()
        viewModel.clearMessages()
    }
    when (val sheet = state.sheet) {
        null -> Unit
        is PivSheet.Pin -> PivPinSheet(
            mode = sheet.mode,
            isBusy = isBusy,
            waitingForBoot = waitingForBoot,
            errorText = state.error,
            onSubmit = { masterPassword, newPin, newPuk ->
                when (sheet.mode) {
                    PivPinSheetMode.SETUP -> viewModel.setup(newPin, newPuk)
                    PivPinSheetMode.CHANGE_PIN -> viewModel.changePin(masterPassword, newPin)
                    PivPinSheetMode.CHANGE_PUK -> viewModel.changePuk(masterPassword, newPuk)
                    PivPinSheetMode.RESET -> viewModel.reset(masterPassword)
                }
            },
            onDismiss = onDismiss
        )
        is PivSheet.Generate -> {
            val replacesKey = session.pivStatus?.slot(sheet.slot)?.parsedAlgorithm != null
            PivGenerateSheet(
                slot = sheet.slot,
                replacesKey = replacesKey,
                isBusy = isBusy,
                waitingForBoot = waitingForBoot,
                errorText = state.error,
                onSubmit = { algorithm, touch ->
                    viewModel.generateKey(sheet.slot, algorithm, touch, overwrite = replacesKey)
                },
                onDismiss = onDismiss
            )
        }
        is PivSheet.Certificate -> PivCertificateSheet(
            isRequest = sheet.isRequest,
            isBusy = isBusy,
            waitingForBoot = waitingForBoot,
            errorText = state.error,
            onSubmit = { commonName, validityDays ->
                if (sheet.isRequest) {
                    viewModel.createRequest(sheet.slot, commonName)
                } else {
                    viewModel.createCertificate(sheet.slot, commonName, validityDays)
                }
            },
            onDismiss = onDismiss
        )
    }
}

@Composable
private fun DeleteDialog(target: PendingDelete, onConfirm: () -> Unit, onDismiss: () -> Unit) {
    val slotName = target.slot.wireValue.uppercase()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (target.key) "Delete the key in $slotName?" else "Delete the certificate in $slotName?") },
        text = {
            Text(
                if (target.key) {
                    "The certificate is deleted too. Data encrypted for this key can no longer be read. " +
                        "Press BOOT on the dongle to confirm."
                } else {
                    "The key stays on the dongle. Computers will not offer it until it has a certificate again."
                }
            )
        },
        confirmButton = {
            TextButton(onClick = onConfirm, modifier = Modifier.testTag("piv_delete_confirm")) {
                Text("Delete", color = MaterialTheme.colorScheme.error)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } }
    )
}
