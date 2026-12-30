package com.vaultkey.s3.ui.components

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Badge
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import com.vaultkey.s3.data.VaultSessionSnapshot
import com.vaultkey.s3.protocol.DongleFeature
import com.vaultkey.s3.protocol.PivJobState
import com.vaultkey.s3.protocol.PivStatusResponse

/** The applications of the smart card. A new one needs a feature bit in the firmware, an entry here and a page. */
enum class SmartCardApp(
    val label: String,
    val purpose: String,
    val icon: ImageVector,
    private val feature: DongleFeature
) {
    PIV("PIV", "Windows sign-in, SSH, signing, mail encryption", Icons.Rounded.Badge, DongleFeature.PIV);

    val title = "$label smart card"

    fun isOffered(session: VaultSessionSnapshot): Boolean = session.isUnlocked && session.supports(feature)

    /** Null until the dongle has answered. */
    fun isSetUp(session: VaultSessionSnapshot): Boolean? = when (this) {
        PIV -> session.pivStatus?.configured
    }

    fun summary(session: VaultSessionSnapshot): String = when (this) {
        PIV -> session.pivStatus?.let(::pivSummary).orEmpty()
    }

    fun matches(query: String): Boolean = title.contains(query, ignoreCase = true) || purpose.contains(query, ignoreCase = true)
}

private fun pivSummary(status: PivStatusResponse): String {
    if (!status.manageable) return "Set up with another vault"
    val keys = when (val count = status.slots.count { it.parsedAlgorithm != null }) {
        0 -> "No keys yet"
        1 -> "1 key"
        else -> "$count keys"
    }
    return when {
        status.job.parsedState == PivJobState.RUNNING -> "Generating key…"
        status.pinRetries == 0 -> "$keys · PIN blocked"
        else -> "$keys · PIN ${triesText(status.pinRetries)}"
    }
}

internal fun triesText(retries: Int): String = when (retries) {
    0 -> "Blocked"
    1 -> "1 try left"
    else -> "$retries tries left"
}

/** A smart card application in the vault list. */
@Composable
fun SmartCardAppCard(app: SmartCardApp, session: VaultSessionSnapshot, onClick: () -> Unit) {
    OptionRow(app.icon, app.title, app.summary(session), "smart_card_${app.name.lowercase()}", onClick = onClick)
}

/** What the vault's + button can add. [apps] are the ones not set up yet, as each exists only once per dongle. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddToDongleSheet(
    apps: List<SmartCardApp>,
    onAddLogin: () -> Unit,
    onAddApp: (SmartCardApp) -> Unit,
    onDismiss: () -> Unit
) {
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        containerColor = MaterialTheme.colorScheme.surfaceContainerLow
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp)
                .padding(bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("Add to dongle", style = MaterialTheme.typography.headlineSmall)
            OptionRow(Icons.Rounded.Password, "Login or 2FA", "Username, password and 2FA code", "add_login", onClick = onAddLogin)
            if (apps.isNotEmpty()) {
                Text(
                    text = "Smart card",
                    style = MaterialTheme.typography.titleSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 4.dp)
                )
            }
            apps.forEach { app ->
                OptionRow(app.icon, app.label, app.purpose, "add_${app.name.lowercase()}", note = "Only one allowed") { onAddApp(app) }
            }
        }
    }
}

@Composable
private fun OptionRow(
    icon: ImageVector,
    title: String,
    text: String,
    tag: String,
    note: String? = null,
    onClick: () -> Unit
) {
    val colors = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(16.dp),
        color = colors.surfaceContainer,
        border = BorderStroke(1.dp, colors.outline.copy(alpha = 0.45f)),
        modifier = Modifier
            .fillMaxWidth()
            .testTag(tag)
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(colors.surfaceContainerHigh),
                contentAlignment = Alignment.Center
            ) {
                Icon(icon, contentDescription = null, tint = colors.primary, modifier = Modifier.size(22.dp))
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(title, style = MaterialTheme.typography.titleSmall)
                Text(text, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
                if (note != null) {
                    Text(note, style = MaterialTheme.typography.labelMedium, color = colors.primary, modifier = Modifier.padding(top = 4.dp))
                }
            }
            Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, contentDescription = null, tint = colors.onSurfaceVariant)
        }
    }
}
