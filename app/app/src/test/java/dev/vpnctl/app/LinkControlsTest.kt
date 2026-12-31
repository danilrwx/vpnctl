package dev.vpnctl.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class LinkControlsTest {
    @Test
    fun `entry policy is distinct from transport policy and matches Routing`() {
        val links = parseHostLinks(
            """[
                {"from":"a","to":"x","policy":"auto","exitPolicy":"priority","paused":true,"prioritySupported":true},
                {"from":"a","to":"y","policy":"auto","exitPolicy":"priority","preferred":true,"prioritySupported":true},
                {"from":"b","to":"z","exitPolicy":"fixed","preferred":true}
            ]""",
        )
        assertTrue(links.first().paused)
        assertEquals(ExitChoice("priority", "y"), currentExit("a", links))
        assertEquals(currentExit("a", links), currentExit("a", links, "priority · prefer y"))
        assertEquals(ExitChoice("fixed", "z"), currentExit("b", links))
        assertEquals(
            listOf(ExitChoice("auto", ""), ExitChoice("priority", "y"), ExitChoice("fixed", "y")),
            exitChoices("a", links),
        )
    }

    @Test
    fun `older links allow fixed but never advertise priority without support`() {
        val links = parseHostLinks("""[{"from":"a","to":"x","policy":"fixed"}]""")
        assertEquals(ExitChoice("auto", ""), currentExit("a", links))
        assertEquals(ExitChoice("fixed", "x"), currentExit("a", links, "fixed · prefer x"))
        assertEquals(listOf(ExitChoice(), ExitChoice("fixed", "x")), exitChoices("a", links))
    }
}
