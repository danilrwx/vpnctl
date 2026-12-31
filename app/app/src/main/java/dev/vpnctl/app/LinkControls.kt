package dev.vpnctl.app

import android.widget.Toast
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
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
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

internal data class ExitChoice(val policy: String = "auto", val prefer: String = "") {
    val label: String get() = when (policy) {
        "priority" -> "Prefer $prefer"
        "fixed" -> "Fixed · $prefer"
        else -> "Auto"
    }
}

internal fun currentExit(entry: String, links: List<LinkRow>, summary: String = ""): ExitChoice {
    val outgoing = links.filter { it.from == entry }
    val policy = summary.substringBefore(' ').ifBlank { outgoing.firstOrNull()?.exitPolicy.orEmpty() }
    if (policy != "priority" && policy != "fixed") return ExitChoice()
    val target = outgoing.firstOrNull { it.preferred }?.to ?: summary.substringAfter("prefer ", "").trim()
    return ExitChoice(policy, target)
}

internal fun exitChoices(entry: String, links: List<LinkRow>): List<ExitChoice> = buildList {
    add(ExitChoice())
    for (link in links) {
        if (link.from != entry || link.paused) continue
        if (link.prioritySupported) add(ExitChoice("priority", link.to))
        add(ExitChoice("fixed", link.to))
    }
}

@Composable
internal fun ExitDialog(
    entry: String,
    links: List<LinkRow>,
    current: ExitChoice,
    onDismiss: () -> Unit,
    onSaved: () -> Unit,
) {
    val choices = exitChoices(entry, links)
    var selected by remember(entry, current) { mutableStateOf(current) }
    LinkChangeDialog(
        entry = entry,
        title = "Exit for $entry",
        confirm = "Save",
        enabled = selected != current && selected in choices,
        onDismiss = onDismiss,
        onSaved = onSaved,
        save = { app -> app.setExit(entry, selected.policy, selected.prefer) },
    ) { busy ->
        Text("Current: ${current.label}")
        Text("Auto picks the fastest exit. Fixed uses only the chosen exit, with no fallback.")
        if (choices.any { it.policy == "priority" }) {
            Text("Prefer always uses that exit while healthy, fails over if it goes down and switches back on recovery.")
        }
        choices.forEach { choice ->
            val checked = choice == selected
            Row(
                modifier = Modifier.fillMaxWidth().selectable(
                    selected = checked,
                    enabled = !busy,
                    role = Role.RadioButton,
                    onClick = { selected = choice },
                ).padding(vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                RadioButton(selected = checked, onClick = null)
                Text(choice.label)
            }
        }
    }
}

@Composable
internal fun MaintenanceDialog(link: LinkRow, onDismiss: () -> Unit, onSaved: () -> Unit) {
    val action = if (link.paused) "Resume" else "Pause"
    val pinned = !link.paused && link.preferred && link.exitPolicy in listOf("priority", "fixed")
    LinkChangeDialog(
        enabled = !pinned,
        entry = link.from,
        title = "$action ${link.from} → ${link.to}?",
        confirm = action,
        onDismiss = onDismiss,
        onSaved = onSaved,
        save = { app -> app.setLinkPaused(link.from, link.to, !link.paused) },
    ) {
        when {
            pinned -> Text("First change Exit policy to Auto or choose another exit for ${link.from}.")
            link.paused -> Text("Make this link available for routing again.")
            else -> Text("Stop routing through this link for maintenance. Keep at least one usable exit.")
        }
        Text("This changes only this link. It does not power the server on or off.")
    }
}

@Composable
private fun LinkChangeDialog(
    entry: String,
    title: String,
    confirm: String,
    enabled: Boolean = true,
    onDismiss: () -> Unit,
    onSaved: () -> Unit,
    save: (mobile.App) -> String,
    content: @Composable ColumnScope.(Boolean) -> Unit,
) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    val next = "Push, then Apply to entry $entry."
    AppDialog(
        title = title,
        onDismiss = { if (!busy) onDismiss() },
        confirmLabel = if (busy) "Saving…" else confirm,
        confirmEnabled = enabled && !busy,
        onConfirm = {
            if (!busy) {
                busy = true
                error = ""
                scope.launch {
                    try {
                        withContext(Dispatchers.IO) { save(checkNotNull(Core.current()) { "No local state" }) }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        error = e.message.orEmpty().ifBlank { "Could not save changes" }
                        busy = false
                        return@launch
                    }
                    Toast.makeText(ctx, "Saved locally. $next", Toast.LENGTH_LONG).show()
                    onSaved()
                }
            }
        },
    ) {
        Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            content(busy)
            Text("Changes are local until you deploy them. $next", style = MaterialTheme.typography.bodySmall, color = Muted)
            if (error.isNotEmpty()) Text(error, color = DangerText)
        }
    }
}
