package dev.nefario.weft

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import androidx.core.content.ContextCompat

/**
 * The Quick Settings tile: connects with the selected profile, or
 * disconnects. Opens the app where that takes the user: to allow the VPN,
 * to pick a profile, or if Android doesn't let us start the VPN from here.
 */
class WeftTileService : TileService() {
    /** While the tile is visible: follows the VPN's state. */
    private var receiver: BroadcastReceiver? = null

    override fun onStartListening() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(c: Context, intent: Intent) = update()
        }
        ContextCompat.registerReceiver(
            this, receiver, IntentFilter(State.ACTION_CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED,
        )
        this.receiver = receiver
        update()
    }

    override fun onStopListening() {
        receiver?.let { unregisterReceiver(it) }
        receiver = null
    }

    override fun onClick() {
        when (State.read(this)) {
            is State.Running, is State.Connecting, is State.Waiting -> WeftVpnService.disconnect(this)
            is State.Stopped, is State.Failed -> connect()
        }
    }

    private fun connect() {
        val profile = Profiles(this).selected()
        if (profile == null || VpnService.prepare(this) != null) {
            openApp()
            return
        }
        try {
            WeftVpnService.connect(this, profile)
        } catch (e: IllegalStateException) {
            // ForegroundServiceStartNotAllowedException: from the app, then
            Log.w(TAG, "can't start the VPN from the tile", e)
            openApp()
        }
    }

    private fun update() {
        val tile = qsTile ?: return
        val state = State.read(this)
        tile.state = when (state) {
            is State.Running, is State.Connecting, is State.Waiting -> Tile.STATE_ACTIVE
            is State.Stopped, is State.Failed -> Tile.STATE_INACTIVE
        }
        tile.subtitle = when (state) {
            is State.Running -> state.profile
            is State.Connecting, is State.Waiting -> getString(R.string.tile_connecting)
            is State.Failed -> getString(R.string.tile_failed)
            is State.Stopped -> {
                val profiles = Profiles(this)
                val id = profiles.selected()
                profiles.list().find { it.id == id }?.name ?: getString(R.string.no_profile)
            }
        }
        tile.updateTile()
    }

    private fun openApp() {
        val intent = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent, PendingIntent.FLAG_IMMUTABLE))
        } else {
            @Suppress("DEPRECATION")
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        private const val TAG = "weft"
    }
}
