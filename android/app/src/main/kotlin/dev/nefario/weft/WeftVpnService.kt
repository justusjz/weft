package dev.nefario.weft

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.net.InetAddress
import kotlin.concurrent.thread

/**
 * The VPN: runs a Weft node on the TUN device the system gives us. Runs in a
 * process of its own (see the manifest), so that a crash in it (Weft aborts
 * on bugs) doesn't take the app down. The system starts it for always-on VPN
 * too, with the selected profile.
 */
class WeftVpnService : VpnService() {
    /** The running node's handle, and its profile's name. Main thread only. */
    private var running: Pair<Long, String>? = null

    /** Tells the running node about network changes. Main thread only. */
    private var watcher: NetworkWatcher? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> disconnect()
            // ours, or the system's for always-on VPN (SERVICE_INTERFACE)
            else -> connect(intent?.getStringExtra(EXTRA_PROFILE))
        }
        return START_NOT_STICKY
    }

    private fun connect(requested: String?) {
        val profiles = Profiles(this)
        val id = requested ?: profiles.selected()
        var name = profiles.list().find { it.id == id }?.name ?: ""
        // right away: Android ends a service started in the foreground
        // that doesn't say so within seconds, also one about to fail
        startForeground(name)
        if (id == null) {
            fail("", getString(R.string.no_profile))
            return
        }
        running?.let { (handle, _) -> Weft.stop(handle) }
        try {
            val profile = profiles.read(id)
            val iface = Weft.inspect(profile)
            name = iface.name
            State.write(this, State.Connecting(name))
            // before establishing: then, our network is still the underlying one
            val connectivity = getSystemService(ConnectivityManager::class.java)
            val network = connectivity.activeNetwork
            val properties = connectivity.getLinkProperties(network)
            val dns = dnsServers(properties)
            val builder = Builder()
                .setSession(name)
                .setMtu(iface.mtu)
                .setMetered(false)
                .setConfigureIntent(openApp())
                // Weft's own UDP sockets must not go through the VPN
                .addDisallowedApplication(packageName)
            for (address in iface.addresses) {
                val (ip, len) = prefix(address)
                builder.addAddress(ip, len)
            }
            for (route in iface.routes) {
                val (ip, len) = prefix(route)
                builder.addRoute(ip, len)
            }
            val tun = builder.establish() ?: throw IllegalStateException("the VPN isn't allowed (anymore)")
            val handle = Weft.start(profile, tun.detachFd(), dns)
            running = handle to name
            watcher?.close()
            watcher = NetworkWatcher(connectivity, handle, Seen.of(network, properties))
            State.write(this, State.Running(name))
            thread(name = "weft-await") {
                val reason = Weft.await(handle)
                // back on the main thread, where `running` lives
                mainExecutor.execute { stopped(handle, name, reason) }
            }
        } catch (e: Exception) {
            Log.e(TAG, "can't connect", e)
            fail(name, e.message ?: e.toString())
        }
    }

    private fun disconnect() {
        val (handle, _) = running ?: run {
            stopService()
            return
        }
        Weft.stop(handle)
    }

    /** The node with [handle] has stopped, by [disconnect] if [reason] is null. */
    private fun stopped(handle: Long, name: String, reason: String?) {
        if (running?.first != handle) return
        running = null
        watcher?.close()
        watcher = null
        if (reason == null) {
            State.write(this, State.Stopped)
            stopService()
        } else {
            fail(name, reason)
        }
    }

    private fun fail(name: String, reason: String) {
        State.write(this, State.Failed(name, reason))
        stopService()
    }

    private fun stopService() {
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Another VPN took over, or the user revoked ours. */
    override fun onRevoke() {
        disconnect()
    }

    override fun onDestroy() {
        watcher?.close()
        running?.let { (handle, _) -> Weft.stop(handle) }
        super.onDestroy()
    }

    /** What the node was last told about the network it runs over. */
    private data class Seen(val network: Network?, val addresses: Set<InetAddress>, val dns: List<String>) {
        companion object {
            fun of(network: Network?, properties: LinkProperties?) = Seen(
                network,
                properties?.linkAddresses.orEmpty().map { it.address }.toSet(),
                dnsServers(properties).toList(),
            )
        }
    }

    /**
     * Tells the node with [handle] when the network under it changes: another
     * network (Wi-Fi, mobile data), or new addresses or DNS servers on the
     * same one. Everything happens on the main thread.
     */
    private class NetworkWatcher(
        private val connectivity: ConnectivityManager,
        private val handle: Long,
        private var seen: Seen,
    ) {
        /** Networks other than VPNs, and what we know of them. */
        private val physical = mutableMapOf<Network, Pair<NetworkCapabilities?, LinkProperties?>>()

        /** The best of them, as Android says (from Android 12). */
        private var best: Network? = null

        private val handler = Handler(Looper.getMainLooper())

        /** A second after the last news: networks come and go in steps. */
        private val check = Runnable { check() }

        private val physicalCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
                update { physical[network] = capabilities to physical[network]?.second }

            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) =
                update { physical[network] = physical[network]?.first to properties }

            override fun onLost(network: Network) = update { physical.remove(network) }
        }

        // not the default network: for our app, that's our VPN, even though
        // the app is excluded from it
        private val bestCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) = update { best = network }

            override fun onLost(network: Network) = update { if (best == network) best = null }
        }

        init {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            connectivity.registerNetworkCallback(request, physicalCallback, handler)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                connectivity.registerBestMatchingNetworkCallback(request, bestCallback, handler)
            }
        }

        private fun update(change: () -> Unit) {
            change()
            handler.removeCallbacks(check)
            handler.postDelayed(check, 1000)
        }

        private fun check() {
            val network = current()
            val now = Seen.of(network, network?.let { physical[it]?.second })
            if (now == seen) return
            Log.i(TAG, "the network changed: ${seen.network} -> ${now.network}")
            seen = now
            Weft.networkChanged(handle, now.dns.toTypedArray())
        }

        /** The network our packets leave through. */
        private fun current(): Network? {
            best?.takeIf { physical[it]?.second != null }?.let { return it }
            // before Android 12: what Android prefers, usually
            fun validated(network: Network) =
                physical[network]?.first?.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) == true
            fun local(network: Network) = physical[network]?.first?.let {
                it.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    it.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
            } == true
            // only those we know enough of
            val networks = physical.filterValues { it.second != null }.keys
            return networks.firstOrNull { validated(it) && local(it) }
                ?: networks.firstOrNull { validated(it) }
                ?: networks.firstOrNull()
        }

        fun close() {
            handler.removeCallbacks(check)
            connectivity.unregisterNetworkCallback(physicalCallback)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                connectivity.unregisterNetworkCallback(bestCallback)
            }
        }
    }

    private fun startForeground(name: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.channel_vpn), NotificationManager.IMPORTANCE_LOW),
        )
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(getString(R.string.connected_to, name))
            .setContentIntent(openApp())
            .setOngoing(true)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED)
        } else {
            startForeground(NOTIFICATION, notification)
        }
    }

    private fun openApp(): PendingIntent =
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)

    companion object {
        private const val TAG = "weft"
        private const val CHANNEL = "vpn"
        private const val NOTIFICATION = 1
        const val ACTION_CONNECT = "dev.nefario.weft.CONNECT"
        const val ACTION_DISCONNECT = "dev.nefario.weft.DISCONNECT"
        const val EXTRA_PROFILE = "profile"

        fun connect(context: Context, profile: String) {
            context.startForegroundService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_CONNECT).putExtra(EXTRA_PROFILE, profile),
            )
        }

        fun disconnect(context: Context) {
            context.startService(Intent(context, WeftVpnService::class.java).setAction(ACTION_DISCONNECT))
        }

        private fun dnsServers(properties: LinkProperties?): Array<String> =
            properties?.dnsServers.orEmpty().mapNotNull { it.hostAddress }.toTypedArray()

        /** "fd00::2/64" */
        private fun prefix(text: String): Pair<InetAddress, Int> {
            val (ip, len) = text.split('/', limit = 2)
            return InetAddress.getByName(ip) to len.toInt()
        }
    }
}
