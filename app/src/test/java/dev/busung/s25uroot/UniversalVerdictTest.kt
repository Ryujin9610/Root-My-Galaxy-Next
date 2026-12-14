package dev.busung.s25uroot

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * What a universal run is, when the phone cannot be asked.
 *
 * This flow is the one with no shell of its own, and on this device that means no reading at all: the kernel's
 * module list is denied to app domains, `/system/bin/su` is not visible to an app even with root live, and the
 * chain's own markers may not arrive because the daemon it starts becomes the KernelSU service instead of
 * returning. A timeout without either handoff marker is not evidence that the daemon started, so only a positive
 * marker can support an unverified verdict when this app has no shell.
 *
 * The exception is the case with a shell: then the app *can* look, and silence means the run really did fail.
 */
class UniversalVerdictTest {

    @Test
    fun `with no shell, an unmarked timeout is not a root`() {
        assertEquals(
            "a timeout without the daemon marker was treated as proof the handoff happened",
            UniversalRootRun.Verdict.Failed,
            UniversalRootRun.verdict(code = 2, reading = UniversalRootRun.Reading.Nothing, canRead = false),
        )
        assertEquals(
            "a positive handoff marker without a shell should remain explicitly unverified",
            UniversalRootRun.Verdict.RootedUnverified,
            UniversalRootRun.verdict(code = 0, reading = UniversalRootRun.Reading.Nothing, canRead = false),
        )
    }

    @Test
    fun `with no shell, a chain that failed is still a failure`() {
        // 3 is "the patches did not land" and 1 is "the daemon exited with an error": neither is a boot that
        // could have been rooted, however blind this app is.
        assertEquals(
            "a chain whose patches did not land is being reported as rooted",
            UniversalRootRun.Verdict.Failed,
            UniversalRootRun.verdict(code = 3, reading = UniversalRootRun.Reading.Nothing, canRead = false),
        )
        assertEquals(
            "a daemon that exited with an error is being reported as root",
            UniversalRootRun.Verdict.Failed,
            UniversalRootRun.verdict(code = 1, reading = UniversalRootRun.Reading.Nothing, canRead = false),
        )
        assertEquals(
            "the chain's own failure marker is ignored",
            UniversalRootRun.Verdict.Failed,
            UniversalRootRun.verdict(code = 2, reading = UniversalRootRun.Reading.Failed, canRead = false),
        )
    }

    @Test
    fun `with a shell, silence is a failure rather than a benefit of the doubt`() {
        assertEquals(
            "a run that could have been looked at and was not found is being reported as rooted, so a daemon " +
                "that died would pass as a success",
            UniversalRootRun.Verdict.Failed,
            UniversalRootRun.verdict(code = 2, reading = UniversalRootRun.Reading.Nothing, canRead = true),
        )
    }

    @Test
    fun `the window waits for a late answer, and a zero window does not wait at all`() {
        var clock = 0L
        var reads = 0
        val lines = mutableListOf<String>()
        val late = UniversalRootRun.awaitRoot(
            windowMillis = 100,
            pollMillis = 10,
            now = { clock },
            sleep = { clock += it },
            read = {
                reads++
                if (reads >= 4) UniversalRootRun.Reading.SuInstalled else UniversalRootRun.Reading.Nothing
            },
            report = { lines += it },
        )
        assertEquals(
            "an answer that arrived on the fourth poll was thrown away, which is the late-root failure itself",
            UniversalRootRun.Reading.SuInstalled,
            late,
        )
        assertEquals("the reader stopped being asked before it answered", 4, reads)
        assertEquals("the wait was not said exactly once", 1, lines.size)

        clock = 0L
        reads = 0
        val never = UniversalRootRun.awaitRoot(
            windowMillis = 100,
            pollMillis = 10,
            now = { clock },
            sleep = { clock += it },
            read = { reads++; UniversalRootRun.Reading.Nothing },
        )
        assertEquals(UniversalRootRun.Reading.Nothing, never)
        assertEquals("a 100ms window answered from 11 readings and no more", 11, reads)

        // The shape the flow uses when no reading can be made at all: one look, no sleep, no window.
        clock = 0L
        reads = 0
        val unreadable = UniversalRootRun.awaitRoot(
            windowMillis = 0,
            pollMillis = 10,
            now = { clock },
            sleep = { clock += it },
            read = { reads++; UniversalRootRun.Reading.Nothing },
        )
        assertEquals(UniversalRootRun.Reading.Nothing, unreadable)
        assertEquals("a zero window still polled more than once", 1, reads)
        assertEquals("a zero window slept, so a run with nothing to wait for still waits", 0L, clock)
    }

    @Test
    fun `a reading that answered is a root, whatever the chain said`() {
        listOf(
            UniversalRootRun.Reading.Live,
            UniversalRootRun.Reading.Marker,
            UniversalRootRun.Reading.SuInstalled,
        ).forEach { reading ->
            assertEquals(
                "a reading of $reading is not being taken as a root",
                UniversalRootRun.Verdict.Rooted,
                UniversalRootRun.verdict(code = 2, reading = reading, canRead = false),
            )
        }
        assertFalse(
            "the chain's account is being stretched to cover a code no step of it produces",
            UniversalRootRun.chainReachedTheDaemon(1) || UniversalRootRun.chainReachedTheDaemon(3),
        )
        assertTrue(
            "the timeout code was accepted as reaching the daemon",
            UniversalRootRun.chainReachedTheDaemon(0) && !UniversalRootRun.chainReachedTheDaemon(2),
        )
    }

    @Test
    fun `an unverified root offers the manager that can confirm it, beside the restart that finishes it`() {
        val viewModel = source("app/src/main/java/dev/busung/s25uroot/InstallViewModel.kt")
        assertTrue(
            "the unverified verdict no longer records the manager to open, so a person who cannot see the root " +
                "the run just created is given nothing to open",
            viewModel.contains("unverifiedRootManager = plan.flavor"),
        )
        assertTrue(
            "the log no longer names the manager for the flavour that was loaded, so the sentence pointing at it " +
                "has nothing to name",
            viewModel.contains("R.string.universal_confirm_in_manager, plan.flavor.label"),
        )
        val screen = source("app/src/main/java/dev/busung/s25uroot/InstallActivity.kt")
        assertTrue(
            "the run screen no longer offers to open the manager for an unverified root",
            screen.contains("KernelSuManager.open(context, manager)"),
        )
        assertTrue(
            "the soft restart is gone from the same row, so an unverified root leaves KernelSU's modules mounted " +
                "with nothing that says what puts them into a Zygote",
            screen.contains("RecoveryTool.SoftReboot"),
        )
        assertTrue(
            "both the manager and the restart claim the row's one Priority answer, so there are two loud answers " +
                "again",
            screen.contains("role = if (manager == null)"),
        )
    }

    private fun source(path: String): String {
        val direct = java.io.File(path)
        val fromRoot = java.io.File("../$path")
        return when {
            direct.isFile -> direct.readText()
            fromRoot.isFile -> fromRoot.readText()
            else -> error("no such file from the test's working directory: $path")
        }
    }
}
