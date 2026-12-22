package dev.nefario.weft

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.DnsResolver
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.system.OsConstants
import android.util.Log
import java.net.InetAddress
import java.util.concurrent.Executor
import kotlin.concurrent.thread

/**
 * The VPN: runs a Weft node on the TUN device the system gives us. Runs in a
 * process of its own (see the manifest), so that a crash in it (Weft aborts
 * on bugs) doesn't take the app down. The system starts it for always-on VPN
 * too, with the selected profile.
 *
 * It also owns every enrollment thread (see [Weft.event]): a running
 * node's, and, while the VPN is off, one alone, to wait for a new
 * certificate before connecting, or to sign in again. Never two for the
 * same device at once, as both would renew: whatever comes next only starts
 * once everything before it has ended.
 */
class WeftVpnService : VpnService() {
    private data class Running(
        val handle: Long,
        val profile: String,
        val name: String,
        val iface: Interface,
        val enrolled: Boolean,
        var notAfter: Long,
        /** The routes its network offers that the user hasn't decided on: told once about new ones. */
        var undecided: Set<String>,
    )

    /** The running node. Main thread only, like everything here. */
    private var running: Running? = null

    /**
     * An enrolled profile's enrollment thread alone, while the VPN is off:
     * waiting for a valid certificate to [connect] with, or signing in again.
     */
    private class Alone(val handle: Long, val profile: String, val name: String, var connect: Boolean)

    private var alone: Alone? = null

    /** Nodes and event loops that haven't ended yet. */
    private var ending = 0

    /** What to do once everything has ended (connect again); nothing: stop. */
    private var next: (() -> Unit)? = null

    /** The state to show once everything has ended, without [next]. */
    private var finalState: State = State.Stopped

    /** Tells the running node about network changes. */
    private var watcher: NetworkWatcher? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> disconnect()
            ACTION_REAUTH -> reauth(intent.getStringExtra(EXTRA_PROFILE) ?: "")
            ACTION_REAUTH_CANCEL -> handleFor(intent.getStringExtra(EXTRA_PROFILE) ?: "")?.let { endAlone(it) }
            ACTION_REAUTH_CODE ->
                reauthCode(intent.getStringExtra(EXTRA_PROFILE) ?: "", intent.getStringExtra(EXTRA_CODE) ?: "")
            ACTION_DNS_STATUS -> dnsStatus(intent.getStringExtra(EXTRA_PROFILE) ?: "")
            ACTION_REFRESH -> refresh(intent.getStringExtra(EXTRA_PROFILE) ?: "")
            // ours, or the system's for always-on VPN (SERVICE_INTERFACE)
            else -> connect(intent?.getStringExtra(EXTRA_PROFILE))
        }
        return START_NOT_STICKY
    }

    private fun idle() = running == null && alone == null && ending == 0

    private fun connect(requested: String?) {
        val profiles = Profiles(this)
        val id = requested ?: profiles.selected()
        val name = profiles.list().find { it.id == id }?.name ?: ""
        // right away: Android ends a service started in the foreground
        // that doesn't say so within seconds, also one about to fail
        startForeground(getString(R.string.connected_to, name))
        if (id == null) {
            fail("", getString(R.string.no_profile))
            return
        }
        alone?.takeIf { it.profile == id }?.let {
            // signing in, or waiting: connects once the certificate is valid
            it.connect = true
            State.write(this, State.Waiting(name))
            return
        }
        if (!idle()) {
            next = { connect(id) }
            stopAll()
            return
        }
        start(profiles, id, name)
    }

    /** Connects to the profile [id]; nothing else runs. */
    private fun start(profiles: Profiles, id: String, profileName: String) {
        var name = profileName
        try {
            val profile = profiles.read(id)
            val state = profiles.state(id)
            var notAfter = 0L
            if (state != null) {
                val summary = Weft.summary(state)
                if (summary.removed) {
                    fail(name, getString(R.string.removed))
                    return
                }
                if (!summary.valid) {
                    waitForCertificate(id, name.ifEmpty { summary.name }, profile, state, connect = true)
                    return
                }
                notAfter = summary.notAfter
            }
            val routes = profiles.routes(id)
            val iface = Weft.inspect(profile, state, routes)
            // the profile's name (the network's), not the device's
            if (name.isEmpty()) name = iface.name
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
            // Weft's own resolver: every app's DNS goes to it, through the VPN
            for (server in iface.dns) {
                val ip = InetAddress.getByName(server)
                builder.addDnsServer(ip).addRoute(ip, if (server.contains(':')) 128 else 32)
            }
            // a family without an address, route or DNS server of ours would
            // be blocked altogether (e.g. all IPv4 with an IPv6-only
            // overlay): let it go to the underlying network instead. Only
            // the routes above go through the VPN either way
            builder.allowFamily(OsConstants.AF_INET).allowFamily(OsConstants.AF_INET6)
            val tun = builder.establish() ?: throw IllegalStateException("the VPN isn't allowed (anymore)")
            val handle = Weft.start(profile, state, routes, tun.detachFd(), dns)
            running = Running(handle, id, name, iface, state != null, notAfter, undecided(profiles, id))
            ending += 1
            if (state != null) {
                ending += 1
                EventLoop(this, id, name, handle, onState = { newState(handle, it) }, onEnd = { ended() })
            }
            watcher?.close()
            watcher = NetworkWatcher(connectivity, handle, Seen.of(network, properties))
            State.write(this, State.Running(name))
            startForeground(getString(R.string.connected_to, name))
            val shown = name
            if (iface.dns.isNotEmpty()) {
                thread(name = "weft-dns") { askUpstream(handle) }
            }
            thread(name = "weft-await") {
                val reason = Weft.await(handle)
                // back on the main thread, where `running` lives
                mainExecutor.execute { stopped(handle, shown, reason) }
            }
        } catch (e: Exception) {
            Log.e(TAG, "can't connect", e)
            fail(name, e.message ?: e.toString())
        }
    }

    /**
     * Runs the enrollment thread alone, for an enrolled profile whose
     * certificate expired (it renews it, or the user signs in again), or
     * to sign in again while the VPN is off. [connect]: once it's valid.
     */
    private fun waitForCertificate(id: String, name: String, profile: String, state: String, connect: Boolean): Long {
        val handle = Weft.startEnrollment(profile, state)
        val waiting = Alone(handle, id, name, connect)
        alone = waiting
        ending += 1
        EventLoop(this, id, name, handle, onState = { stateAlone(waiting, it) }, onEnd = {
            if (alone === waiting) alone = null
            ended()
        })
        if (connect) {
            State.write(this, State.Waiting(name))
            startForeground(getString(R.string.waiting_for, name))
        } else {
            startForeground(getString(R.string.signing_in, name))
        }
        return handle
    }

    /**
     * Asks the underlying network's resolvers what the apps ask Weft's
     * resolver, until the node stops. Our own process is excluded from the
     * VPN, so its default network (null) is the underlying one, with its
     * Private DNS. The answers come on the main thread.
     */
    private fun askUpstream(handle: Long) {
        val resolver = DnsResolver.getInstance()
        val inline = Executor { it.run() }
        while (true) {
            val query = Weft.dnsQuery(handle) ?: return
            resolver.rawQuery(null, query.msg, DnsResolver.FLAG_EMPTY, inline, null,
                object : DnsResolver.Callback<ByteArray> {
                    override fun onAnswer(answer: ByteArray, rcode: Int) =
                        Weft.dnsAnswer(handle, query.id, answer)

                    override fun onError(error: DnsResolver.DnsException) =
                        Weft.dnsAnswer(handle, query.id, null)
                })
        }
    }

    /** A new state from the enrollment thread alone. */
    private fun stateAlone(waiting: Alone, state: String) {
        val summary = Weft.summary(state)
        if (summary.removed) {
            finalState = State.Failed(waiting.name, getString(R.string.removed))
            Weft.stopEnrollment(waiting.handle)
        } else if (summary.valid && waiting.connect) {
            next = { connect(waiting.profile) }
            Weft.stopEnrollment(waiting.handle)
        }
    }

    /** A new state from the running node's enrollment thread (the node took it already, if it could). */
    private fun newState(handle: Long, state: String) {
        val current = running?.takeIf { it.handle == handle } ?: return
        val summary = Weft.summary(state)
        if (summary.removed) {
            // the node stops by itself
            finalState = State.Failed(current.name, getString(R.string.removed))
            return
        }
        if (summary.notAfter != current.notAfter) {
            // a new certificate: signed in again, if that was needed
            current.notAfter = summary.notAfter
            Profiles(this).setReauth(current.profile, false)
            Notifications.signedIn(this)
        }
        val profiles = Profiles(this)
        val undecided = undecided(profiles, current.profile)
        if (!current.undecided.containsAll(undecided)) {
            Notifications.routes(this, current.name)
        }
        current.undecided = undecided
        val iface = runCatching {
            Weft.inspect(profiles.read(current.profile), state, profiles.routes(current.profile))
        }.getOrNull()
        if (iface != current.iface) {
            Log.i(TAG, "the new certificate needs a new TUN device: connecting again")
            next = { connect(current.profile) }
            stopAll()
        }
    }

    private fun undecided(profiles: Profiles, id: String): Set<String> =
        profiles.offeredRoutes(id).filter { it.state == OfferedRoute.UNDECIDED }.map { it.prefix }.toSet()

    /** Signs in again (asked by the app): through the running node, or the enrollment thread alone. */
    private fun reauth(id: String) {
        val profiles = Profiles(this)
        val name = profiles.list().find { it.id == id }?.name ?: ""
        // started in the foreground for this, too
        running?.let { startForeground(getString(R.string.connected_to, it.name)) }
            ?: startForeground(getString(R.string.signing_in, name))
        val handle = handleFor(id) ?: if (idle()) {
            try {
                val state = profiles.state(id) ?: throw IllegalStateException(getString(R.string.not_enrolled))
                waitForCertificate(id, name, profiles.read(id), state, connect = false)
            } catch (e: Exception) {
                answer(id, error = e.message ?: e.toString())
                stopIfIdle()
                return
            }
        } else {
            answer(id, error = getString(R.string.busy))
            return
        }
        thread(name = "weft-reauth") {
            val (url, error) = try {
                Weft.reauth(handle) to null
            } catch (e: Exception) {
                null to (e.message ?: e.toString())
            }
            mainExecutor.execute {
                answer(id, url = url, error = error)
                if (error != null) endAlone(handle)
            }
        }
    }

    private fun reauthCode(id: String, code: String) {
        val handle = handleFor(id) ?: run {
            answer(id, error = getString(R.string.reauth_gone))
            return
        }
        thread(name = "weft-reauth") {
            val progress = Weft.reauthCode(handle, code)
            mainExecutor.execute {
                if (progress.error == null) {
                    Profiles(this).setReauth(id, false)
                    Notifications.signedIn(this)
                    endAlone(handle)
                } else if (!progress.again) {
                    endAlone(handle)
                }
                answer(id, error = progress.error, again = progress.again, done = progress.error == null)
            }
        }
    }

    /** When the user last had each profile ask its server ([SystemClock.elapsedRealtime]). */
    private val refreshedAt = mutableMapOf<String, Long>()

    /**
     * Asks the enrolled profile [id]'s server for a new configuration now
     * (asked by the app): through the running node, or the enrollment
     * thread alone, started for this. At most once a minute per profile,
     * also across threads alone. Answers with [ACTION_REFRESH_ANSWER].
     */
    private fun refresh(id: String) {
        val profiles = Profiles(this)
        val name = profiles.list().find { it.id == id }?.name ?: ""
        // started in the foreground for this, too
        running?.let { startForeground(getString(R.string.connected_to, it.name)) }
            ?: startForeground(getString(R.string.refreshing, name))
        val last = refreshedAt[id]
        if (last != null && SystemClock.elapsedRealtime() - last < 60_000) {
            refreshAnswer(id, result = "too_soon")
            stopIfIdle()
            return
        }
        val existing = handleFor(id)
        val handle = existing ?: if (idle()) {
            try {
                val state = profiles.state(id) ?: throw IllegalStateException(getString(R.string.not_enrolled))
                waitForCertificate(id, name, profiles.read(id), state, connect = false).also {
                    startForeground(getString(R.string.refreshing, name))
                }
            } catch (e: Exception) {
                refreshAnswer(id, error = e.message ?: e.toString())
                stopIfIdle()
                return
            }
        } else {
            refreshAnswer(id, error = getString(R.string.busy))
            return
        }
        refreshedAt[id] = SystemClock.elapsedRealtime()
        thread(name = "weft-refresh") {
            val (result, error) = try {
                Weft.refresh(handle) to null
            } catch (e: Exception) {
                null to (e.message ?: e.toString())
            }
            mainExecutor.execute {
                refreshAnswer(id, result = result, error = error)
                // only the thread started for this (not one signing in)
                if (existing == null) endAlone(handle)
            }
        }
    }

    private fun refreshAnswer(id: String, result: String? = null, error: String? = null) {
        sendBroadcast(
            Intent(ACTION_REFRESH_ANSWER).setPackage(packageName)
                .putExtra(EXTRA_PROFILE, id)
                .putExtra(EXTRA_RESULT, result)
                .putExtra(EXTRA_ERROR, error),
        )
    }

    /** The enrollment thread for profile [id] (the running node's, or alone). */
    private fun handleFor(id: String): Long? =
        running?.takeIf { it.profile == id && it.enrolled }?.handle ?: alone?.takeIf { it.profile == id }?.handle

    /** Ends the enrollment thread alone with [handle], unless it waits to connect. */
    private fun endAlone(handle: Long) {
        alone?.takeIf { it.handle == handle && !it.connect }?.let { Weft.stopEnrollment(it.handle) }
    }

    /** Answers the app with the resolver's status, if [id] runs (see [ACTION_DNS_STATUS_ANSWER]). */
    private fun dnsStatus(id: String) {
        val handle = running?.takeIf { it.profile == id }?.handle
        if (handle == null) {
            // started for this alone
            if (idle()) stopSelf()
            return
        }
        // it waits for the resolver's thread
        thread(name = "dns-status") {
            sendBroadcast(
                Intent(ACTION_DNS_STATUS_ANSWER).setPackage(packageName)
                    .putExtra(EXTRA_PROFILE, id)
                    .putExtra(EXTRA_JSON, Weft.dnsStatus(handle)),
            )
        }
    }

    /** Tells the app how signing in again goes (see [ACTION_REAUTH_ANSWER]). */
    private fun answer(id: String, url: String? = null, error: String? = null, again: Boolean = false, done: Boolean = false) {
        sendBroadcast(
            Intent(ACTION_REAUTH_ANSWER).setPackage(packageName)
                .putExtra(EXTRA_PROFILE, id)
                .putExtra(EXTRA_URL, url)
                .putExtra(EXTRA_ERROR, error)
                .putExtra(EXTRA_AGAIN, again)
                .putExtra(EXTRA_DONE, done),
        )
    }

    private fun stopAll() {
        running?.let { Weft.stop(it.handle) }
        alone?.let { Weft.stopEnrollment(it.handle) }
    }

    private fun disconnect() {
        next = null
        finalState = State.Stopped
        if (idle()) stopIfIdle() else stopAll()
    }

    /** The node with [handle] has stopped, by [disconnect] if [reason] is null. */
    private fun stopped(handle: Long, name: String, reason: String?) {
        if (running?.handle == handle) {
            running = null
            watcher?.close()
            watcher = null
        }
        if (reason != null && next == null) finalState = State.Failed(name, reason)
        ended()
    }

    /** A node or event loop has ended. */
    private fun ended() {
        ending -= 1
        stopIfIdle()
    }

    /** Once everything has ended: what's next, or stop. */
    private fun stopIfIdle() {
        if (!idle()) return
        val action = next
        next = null
        if (action != null) {
            action()
            return
        }
        State.write(this, finalState)
        finalState = State.Stopped
        stopService()
    }

    private fun fail(name: String, reason: String) {
        finalState = State.Failed(name, reason)
        stopIfIdle()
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
        stopAll()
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

    private fun startForeground(title: String) {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.channel_vpn), NotificationManager.IMPORTANCE_LOW),
        )
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle(title)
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
        const val ACTION_REAUTH = "dev.nefario.weft.REAUTH"
        const val ACTION_REAUTH_CODE = "dev.nefario.weft.REAUTH_CODE"
        const val ACTION_REAUTH_CANCEL = "dev.nefario.weft.REAUTH_CANCEL"
        /**
         * How signing in again goes, for the app only: [EXTRA_URL] to sign
         * in at, or [EXTRA_ERROR] ([EXTRA_AGAIN]: another code may be
         * tried), or [EXTRA_DONE].
         */
        const val ACTION_REAUTH_ANSWER = "dev.nefario.weft.REAUTH_ANSWER"
        /** Asks for the resolver's status, answered with [ACTION_DNS_STATUS_ANSWER] if the profile runs. */
        const val ACTION_DNS_STATUS = "dev.nefario.weft.DNS_STATUS"
        /** The resolver's status, for the app only: [EXTRA_JSON], null without a resolver. */
        const val ACTION_DNS_STATUS_ANSWER = "dev.nefario.weft.DNS_STATUS_ANSWER"
        /** Asks an enrolled profile's server for a new configuration now; answered with [ACTION_REFRESH_ANSWER]. */
        const val ACTION_REFRESH = "dev.nefario.weft.REFRESH"
        /**
         * What asking came to, for the app only: [EXTRA_RESULT] ("updated",
         * "unchanged" or "too_soon"), or [EXTRA_ERROR].
         */
        const val ACTION_REFRESH_ANSWER = "dev.nefario.weft.REFRESH_ANSWER"
        const val EXTRA_RESULT = "result"
        const val EXTRA_JSON = "json"
        const val EXTRA_PROFILE = "profile"
        const val EXTRA_CODE = "code"
        const val EXTRA_URL = "url"
        const val EXTRA_ERROR = "error"
        const val EXTRA_AGAIN = "again"
        const val EXTRA_DONE = "done"

        fun connect(context: Context, profile: String) {
            context.startForegroundService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_CONNECT).putExtra(EXTRA_PROFILE, profile),
            )
        }

        /** Starts signing in again to the enrolled profile [profile]; answers with [ACTION_REAUTH_ANSWER]. */
        fun reauth(context: Context, profile: String) {
            context.startForegroundService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REAUTH).putExtra(EXTRA_PROFILE, profile),
            )
        }

        fun reauthCode(context: Context, profile: String, code: String) {
            context.startService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REAUTH_CODE)
                    .putExtra(EXTRA_PROFILE, profile).putExtra(EXTRA_CODE, code),
            )
        }

        /** The user gave up signing in again. */
        fun reauthCancel(context: Context, profile: String) {
            context.startService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REAUTH_CANCEL).putExtra(EXTRA_PROFILE, profile),
            )
        }

        /** Asks the enrolled profile [profile]'s server for a new configuration now. */
        fun refresh(context: Context, profile: String) {
            context.startForegroundService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_REFRESH).putExtra(EXTRA_PROFILE, profile),
            )
        }

        fun dnsStatus(context: Context, profile: String) {
            context.startService(
                Intent(context, WeftVpnService::class.java).setAction(ACTION_DNS_STATUS).putExtra(EXTRA_PROFILE, profile),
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
