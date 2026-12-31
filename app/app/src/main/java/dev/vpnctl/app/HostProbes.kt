package dev.vpnctl.app

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import mobile.App

/** Navigation cancels the screen's subscriptions, not the bounded requests another
 * screen is about to reuse. Store only the latest revision, never data on disk. */
internal class HostProbes(private val scope: CoroutineScope) {
    private var revision: Any? = null
    private var started = 0L
    private var requests = emptyMap<String, Deferred<PlanHost>>()

    @Synchronized
    fun start(
        key: Any,
        names: Set<String>,
        refresh: Boolean,
        prepare: () -> (String) -> PlanHost,
    ): Map<String, Deferred<PlanHost>> {
        val now = System.nanoTime()
        if (!refresh && revision == key && now - started < 30_000_000_000L && requests.keys.containsAll(names)) {
            return requests.filterKeys { it in names }
        }
        revision = key
        started = now
        val batch = scope.async { prepare() }
        requests = names.associateWith { name -> scope.async { batch.await()(name) } }
        return requests
    }
}

private val probes = HostProbes(CoroutineScope(SupervisorJob() + Dispatchers.IO))

internal suspend fun loadPlans(
    app: App?,
    head: String,
    names: Collection<String>,
    refresh: Boolean,
    publish: (Map<String, PlanHost>) -> Unit,
): String {
    publish(emptyMap())
    if (app == null) return "no state"
    if (names.isEmpty()) return ""
    val jobs = probes.start(app to head, names.toSet(), refresh || head.isEmpty()) {
        val batch = app.prepareProbes()
        val probe: (String) -> PlanHost = { name ->
            parsePlan(batch.probe(name)).single { it.name == name }
        }
        probe
    }
    val results = sortedMapOf<String, PlanHost>()
    var error = ""
    coroutineScope {
        for ((name, job) in jobs) {
            launch {
                try {
                    results[name] = job.await()
                    publish(results.toMap())
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    error = "error: ${e.message}"
                }
            }
        }
    }
    return error
}
