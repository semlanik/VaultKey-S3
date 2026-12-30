package com.vaultkey.s3.ui.screens

import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.PivSlotStatus

@Composable
fun PivSlotCard(
    slot: PivSlot,
    status: PivSlotStatus?,
    isGenerating: Boolean,
    enabled: Boolean,
    onGenerate: () -> Unit,
    onCreateCertificate: () -> Unit,
    onCreateRequest: () -> Unit,
    onImportCertificate: () -> Unit,
    onExportCertificate: () -> Unit,
    onDeleteCertificate: () -> Unit,
    onDeleteKey: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = modifier
            .fillMaxWidth()
            .border(
                1.dp,
                MaterialTheme.colorScheme.outline.copy(alpha = 0.45f),
                RoundedCornerShape(16.dp)
            )
            .testTag("piv_slot_${slot.wireValue}")
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            PivSlotHeader(slot)
            when {
                isGenerating -> PivGeneratingKey()
                status?.parsedAlgorithm == null -> PivEmptySlot(
                    slot = slot,
                    enabled = enabled,
                    onGenerate = onGenerate
                )
                else -> PivExistingKey(
                    slot = slot,
                    status = status,
                    enabled = enabled,
                    onGenerate = onGenerate,
                    onCreateCertificate = onCreateCertificate,
                    onCreateRequest = onCreateRequest,
                    onImportCertificate = onImportCertificate,
                    onExportCertificate = onExportCertificate,
                    onDeleteCertificate = onDeleteCertificate,
                    onDeleteKey = onDeleteKey
                )
            }
        }
    }
}

@Composable
private fun PivSlotHeader(slot: PivSlot) {
    val (title, purpose) = when (slot) {
        PivSlot.AUTHENTICATION -> "Authentication" to "Sign in to Windows, SSH and VPN"
        PivSlot.SIGNATURE -> "Digital signature" to "Signs documents. Asks for the PIN every time"
        PivSlot.KEY_MANAGEMENT -> "Key management" to "Decrypts mail and files"
    }
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = "${slot.wireValue.uppercase()} · $title",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface
        )
        Text(
            text = purpose,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun PivGeneratingKey() {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.5.dp)
        Text(
            text = "Generating key…",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun PivEmptySlot(slot: PivSlot, enabled: Boolean, onGenerate: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
            text = "No key",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Button(
            onClick = onGenerate,
            enabled = enabled,
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 48.dp)
                .testTag("piv_${slot.wireValue}_generate")
        ) {
            Text("Generate key")
        }
    }
}

@Composable
private fun PivExistingKey(
    slot: PivSlot,
    status: PivSlotStatus,
    enabled: Boolean,
    onGenerate: () -> Unit,
    onCreateCertificate: () -> Unit,
    onCreateRequest: () -> Unit,
    onImportCertificate: () -> Unit,
    onExportCertificate: () -> Unit,
    onDeleteCertificate: () -> Unit,
    onDeleteKey: () -> Unit
) {
    var menuExpanded by remember { mutableStateOf(false) }
    val algorithm: PivAlgorithm = status.parsedAlgorithm ?: return
    val hasCertificate = status.hasCert

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                text = algorithm.label,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface
            )
            if (status.touch) {
                Text(
                    text = "BOOT press required",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            Text(
                text = if (hasCertificate) "Certificate stored" else "No certificate",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Button(
                onClick = if (hasCertificate) onExportCertificate else onCreateCertificate,
                enabled = enabled,
                modifier = Modifier
                    .weight(1f)
                    .heightIn(min = 48.dp)
                    .testTag(
                        if (hasCertificate) {
                            "piv_${slot.wireValue}_export_certificate"
                        } else {
                            "piv_${slot.wireValue}_create_certificate"
                        }
                    )
            ) {
                Text(if (hasCertificate) "Export certificate" else "Create certificate")
            }
            Box {
                IconButton(
                    onClick = { menuExpanded = true },
                    enabled = enabled,
                    modifier = Modifier
                        .size(48.dp)
                        .testTag("piv_${slot.wireValue}_more")
                ) {
                    Icon(
                        imageVector = Icons.Rounded.MoreVert,
                        contentDescription = "More",
                        tint = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                DropdownMenu(
                    expanded = menuExpanded,
                    onDismissRequest = { menuExpanded = false }
                ) {
                    PivMenuItem(
                        label = if (hasCertificate) "Replace certificate" else "Create certificate",
                        enabled = enabled,
                        onClick = {
                            menuExpanded = false
                            onCreateCertificate()
                        },
                        modifier = Modifier.testTag("piv_${slot.wireValue}_menu_create_certificate")
                    )
                    PivMenuItem(
                        label = "Certificate request (CSR)",
                        enabled = enabled,
                        onClick = {
                            menuExpanded = false
                            onCreateRequest()
                        },
                        modifier = Modifier.testTag("piv_${slot.wireValue}_menu_create_request")
                    )
                    PivMenuItem(
                        label = "Import certificate",
                        enabled = enabled,
                        onClick = {
                            menuExpanded = false
                            onImportCertificate()
                        },
                        modifier = Modifier.testTag("piv_${slot.wireValue}_menu_import_certificate")
                    )
                    if (hasCertificate) {
                        PivMenuItem(
                            label = "Delete certificate",
                            enabled = enabled,
                            onClick = {
                                menuExpanded = false
                                onDeleteCertificate()
                            },
                            modifier = Modifier.testTag("piv_${slot.wireValue}_menu_delete_certificate")
                        )
                    }
                    PivMenuItem(
                        label = "Generate new key",
                        enabled = enabled,
                        onClick = {
                            menuExpanded = false
                            onGenerate()
                        },
                        modifier = Modifier.testTag("piv_${slot.wireValue}_generate_new_key")
                    )
                    PivMenuItem(
                        label = "Delete key",
                        enabled = enabled,
                        onClick = {
                            menuExpanded = false
                            onDeleteKey()
                        },
                        modifier = Modifier.testTag("piv_${slot.wireValue}_delete_key")
                    )
                }
            }
        }
    }
}

@Composable
private fun PivMenuItem(
    label: String,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier
) {
    DropdownMenuItem(
        text = { Text(label) },
        onClick = onClick,
        enabled = enabled,
        modifier = modifier.heightIn(min = 48.dp)
    )
}
