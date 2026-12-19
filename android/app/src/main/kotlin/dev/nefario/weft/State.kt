package dev.nefario.weft

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import java.io.File

/**
 * The VPN's state, shared between the VPN service (its own process) and the
 * app: kept in a file, so that the app finds it when it starts, and
 * broadcast within the app when it changes. Only the VPN service writes the
 * states it's active in: without its process (a crash, a reboot), they're
 * stale, and [read] corrects them.
 */
sealed interface State {
    data object Stopped : State
    data class Connecting(val profile: String) : State
    data class Running(val profile: String) : State
    /** An enrolled profile whose certificate expired: waiting for a new one, to connect then. */
    data class Waiting(val profile: String) : State
    /** Stopped by an error, not by the user. */
    data class Failed(val profile: String, val reason: String) : State

    companion object {
        const val ACTION_CHANGED = "dev.nefario.weft.STATE_CHANGED"

        private fun file(context: Context) = File(context.filesDir, "state")

        fun read(context: Context): State {
            val state = readFile(context)
            val profile = when (state) {
                is Connecting -> state.profile
                is Running -> state.profile
                is Waiting -> state.profile
                else -> return state
            }
            if (vpnRunning(context)) return state
            // ended without saying so: by a bug if it left a crash, else
            // with the device (a reboot) or killed
            val ended = if (Crashes.read(context).any { it.vpn }) {
                Failed(profile, context.getString(R.string.crashed))
            } else {
                Stopped
            }
            write(context, ended)
            return ended
        }

        /** Whether the VPN service's process runs. */
        fun vpnRunning(context: Context): Boolean =
            context.getSystemService(ActivityManager::class.java).runningAppProcesses.orEmpty()
                .any { it.processName == context.packageName + Crashes.VPN_PROCESS }

        private fun readFile(context: Context): State {
            val lines = file(context).takeIf { it.exists() }?.readLines().orEmpty()
            return when (lines.getOrNull(0)) {
                "connecting" -> Connecting(lines.getOrElse(1) { "" })
                "running" -> Running(lines.getOrElse(1) { "" })
                "waiting" -> Waiting(lines.getOrElse(1) { "" })
                "failed" -> Failed(lines.getOrElse(1) { "" }, lines.drop(2).joinToString("\n"))
                else -> Stopped
            }
        }

        fun write(context: Context, state: State) {
            val text = when (state) {
                Stopped -> "stopped"
                is Connecting -> "connecting\n${state.profile}"
                is Running -> "running\n${state.profile}"
                is Waiting -> "waiting\n${state.profile}"
                is Failed -> "failed\n${state.profile}\n${state.reason}"
            }
            file(context).writeText(text)
            context.sendBroadcast(Intent(ACTION_CHANGED).setPackage(context.packageName))
        }
    }
}
