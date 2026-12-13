package dev.nefario.weft

import android.content.Context
import android.content.Intent
import java.io.File

/**
 * The VPN's state, shared between the VPN service (its own process) and the
 * app: kept in a file, so that the app finds it when it starts, and
 * broadcast within the app when it changes.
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
