package dev.vpnctl.app

import android.widget.Toast
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal sealed class Removal {
    data class Host(val name: String) : Removal()
    data class Link(val from: String, val to: String) : Removal()
}

@Composable
internal fun RemovalDialog(target: Removal, onDismiss: () -> Unit, onRemoved: () -> Unit) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember(target) { mutableStateOf(false) }
    var error by remember(target) { mutableStateOf("") }

    AppDialog(
        title = when (target) {
            is Removal.Host -> "Remove host ${target.name}?"
            is Removal.Link -> "Remove link ${target.from} → ${target.to}?"
        },
        destructive = true,
        onDismiss = { if (!busy) onDismiss() },
        confirmLabel = if (busy) "Removing…" else "Remove",
        confirmEnabled = !busy,
        onConfirm = {
            if (!busy) {
                busy = true
                error = ""
                scope.launch {
                    val message = try {
                        withContext(Dispatchers.IO) {
                            val app = checkNotNull(Core.current()) { "No local state" }
                            when (target) {
                                is Removal.Host -> app.removeHost(target.name)
                                is Removal.Link -> app.removeLink(target.from, target.to)
                            }
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        error = e.message.orEmpty().ifBlank { "Removal failed" }
                        busy = false
                        return@launch
                    }
                    Toast.makeText(ctx, message.ifBlank { "Removed locally" }, Toast.LENGTH_SHORT).show()
                    onRemoved()
                }
            }
        },
    ) {
        Text(
            when (target) {
                is Removal.Host -> "This deletes the host, its inbounds, routing rules and secrets, and all incoming and outgoing links and their keys from local state. " +
                    "Services keep running and access is not revoked on the machine."
                is Removal.Link -> "This deletes all transports and keys for this direction from local state. Both hosts and any reverse link stay."
            },
            style = MaterialTheme.typography.bodyMedium,
        )
        Text(
            "No server changes now. Push when online and apply to the affected hosts that remain.",
            style = MaterialTheme.typography.bodySmall,
            color = Muted,
            modifier = Modifier.padding(top = 8.dp),
        )
        if (error.isNotEmpty()) {
            Text(error, color = DangerText, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 8.dp))
        }
    }
}

@Composable
internal fun HostLinkRow(link: LinkRow, onRemove: () -> Unit, onEdit: (() -> Unit)? = null) {
    val label = "${link.from} → ${link.to}"
    Row(
        modifier = Modifier.fillMaxWidth()
            .then(if (onEdit != null) Modifier.clickable(onClick = onEdit) else Modifier)
            .padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            MonoText(label, color = Ink, style = MaterialTheme.typography.bodyMedium)
            if (link.paused) {
                Text("Paused", style = MaterialTheme.typography.labelMedium, color = Warn)
            } else if (link.preferred && link.exitPolicy != "auto") {
                Text(
                    if (link.exitPolicy == "fixed") "Fixed" else "Preferred",
                    style = MaterialTheme.typography.labelMedium,
                    color = Link,
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                link.protocols.split(" ").filter { it.isNotEmpty() }.forEach { proto ->
                    Pill(proto, if (!link.paused && proto == link.active) PillKind.OK else PillKind.PLAIN)
                }
            }
        }
        IconAction(Icons.Outlined.Delete, onRemove, "Remove link $label", tint = DangerText)
    }
}
