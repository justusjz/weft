package dev.nefario.weft

import android.app.Application
import android.content.Context
import android.os.FileObserver
import java.io.File

/** Gives each of the app's processes its crash file, before anything else runs. */
class WeftApp : Application() {
    override fun onCreate() {
        super.onCreate()
        Crashes.register(this)
    }
}

/**
 * Why Weft ended one of the app's processes: a bug in the native library
 * (a panic) ends the whole process at once, which can't show anything
 * itself. The library writes the reason to the process's file in
 * crashes/ first ([Weft.crashFile]); the app shows it, at its next start,
 * or right away when the VPN service's process ended while the app is
 * open, and deletes it once the user has seen it.
 */
object Crashes {
    /** A crash: which process ([vpn]: the VPN service's), and the reason. */
    class Crash(val file: File, val vpn: Boolean, val text: String)

    /** The VPN service's process name, after the package's (see the manifest). */
    const val VPN_PROCESS = ":vpn"

    private fun dir(context: Context) = File(context.filesDir, "crashes")

    fun register(context: Context) {
        val dir = dir(context)
        dir.mkdirs()
        val vpn = Application.getProcessName().endsWith(VPN_PROCESS)
        Weft.crashFile(File(dir, if (vpn) "vpn.txt" else "app.txt").path)
    }

    /** The crashes not yet shown. */
    fun read(context: Context): List<Crash> =
        dir(context).listFiles { f -> f.name.endsWith(".txt") }.orEmpty().sortedBy { it.name }.mapNotNull { f ->
            runCatching { Crash(f, f.name == "vpn.txt", f.readText()) }.getOrNull()
        }

    /** Calls [onCrash] (on some thread) whenever a crash file appears. */
    fun watch(context: Context, onCrash: () -> Unit): FileObserver =
        object : FileObserver(dir(context), MOVED_TO or CLOSE_WRITE) {
            override fun onEvent(event: Int, path: String?) {
                if (path?.endsWith(".txt") == true) onCrash()
            }
        }.apply { startWatching() }
}
