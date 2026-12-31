package dev.vpnctl.app

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotSame
import kotlin.test.assertSame

class HostProbesTest {
    private fun host(name: String) = PlanHost(name, 0, "", "", true, emptyList(), emptyList())

    @Test
    fun slowHostDoesNotBlockAnotherScreen() = runBlocking {
        val cache = HostProbes(CoroutineScope(coroutineContext + Dispatchers.IO))
        val release = CompletableDeferred<Unit>()
        val jobs = cache.start("a", setOf("slow", "fast"), false) {
            { name ->
                if (name == "slow") runBlocking { release.await() }
                host(name)
            }
        }
        try {
            val next = cache.start("a", setOf("fast"), false) { error("duplicate render") }
            assertSame(jobs.getValue("fast"), next.getValue("fast"))
            assertEquals("fast", withTimeout(2000) { next.getValue("fast").await().name })
            assertFalse(jobs.getValue("slow").isCompleted)
        } finally {
            release.complete(Unit)
        }
    }

    @Test
    fun refreshAndRevisionChangeInvalidatePlans() = runBlocking {
        val cache = HostProbes(this)
        fun start(head: String, refresh: Boolean = false) =
            cache.start(head, setOf("a"), refresh) { ::host }.getValue("a")
        val first = start("1")
        first.await()
        assertSame(first, start("1"))
        val second = start("2")
        assertNotSame(first, second)
        assertNotSame(second, start("2", true))
    }
}
