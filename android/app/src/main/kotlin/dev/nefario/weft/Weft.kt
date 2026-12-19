package dev.nefario.weft

/**
 * Weft itself, in libweft_android.so (android/native): the JNI bridge's
 * native methods.
 */
object Weft {
    init {
        System.loadLibrary("weft_android")
    }

    /**
     * Checks a profile (a Weft configuration with its keys inline, or an
     * enrolled one with its [state]), and says what its TUN device needs.
     * Throws IllegalArgumentException with the reason if it's not valid.
     */
    external fun inspect(profile: String, state: String?): Interface

    /**
     * Runs a node on [tunFd], a TUN device from VpnService.Builder, which
     * this takes over (ParcelFileDescriptor.detachFd()). [dnsServers]: the
     * underlying network's, for host names in the profile, unless it sets
     * dns_servers. Returns a handle; throws IOException if it can't start.
     * With a [state], the handle is also that of the node's enrollment
     * thread (see [event]).
     */
    external fun start(profile: String, state: String?, tunFd: Int, dnsServers: Array<String>): Long

    /**
     * The network under the node changed (another one, or new addresses):
     * tells the peers where we are now. [dnsServers]: the new network's,
     * used as in [start]. Returns quickly; does nothing once stopped.
     */
    external fun networkChanged(handle: Long, dnsServers: Array<String>)

    /** Tells the peers that the tunnels are closed, and stops; returns right away. */
    external fun stop(handle: Long)

    /**
     * Waits until the node has stopped (from a thread of its own), and
     * releases the handle: null after [stop], otherwise why it stopped.
     */
    external fun await(handle: Long): String?

    /**
     * Where this process writes why Weft ended it (a bug: a panic), for
     * the app to show (see [Crashes]). Once, when the process starts.
     */
    external fun crashFile(path: String)

    /** What an invite (weft://enroll?...) says; throws IllegalArgumentException if it's invalid. */
    external fun readInvite(invite: String): InviteInfo

    /**
     * Starts enrolling this device as [name] (blocks: not on the main
     * thread). Throws IOException if the server refuses.
     */
    external fun enroll(invite: String, name: String): Progress

    /** Goes on with the sign-in page's [code], or without one: approved meanwhile? Blocks. */
    external fun collect(handle: Long, code: String?): Progress

    /** Forgets an enrollment in progress. */
    external fun cancel(handle: Long)

    external fun summary(state: String): Summary

    /** The local part of an enrolled profile: everything outbound, inbound only replies. */
    external fun defaultProfile(): String

    /**
     * Runs an enrolled profile's enrollment thread while its VPN is off.
     * Never while the VPN runs with it: both would renew.
     */
    external fun startEnrollment(profile: String, state: String): Long

    /** Stops an enrollment thread; [event] returns null once it has ended. */
    external fun stopEnrollment(handle: Long)

    /**
     * The enrollment thread's next event (blocks: from a thread of its
     * own); null once it has ended. After [Event.STORE], it waits for
     * [stored].
     */
    external fun event(handle: Long): Event?

    /** The state of the last [Event.STORE] is stored (or not, because of [error]). */
    external fun stored(handle: Long, error: String?)

    /** Starts signing in again: where. Blocks; throws IOException. */
    external fun reauth(handle: Long): String

    /** Finishes signing in again with the page's code. Blocks. */
    external fun reauthCode(handle: Long, code: String): Progress

    /**
     * With `[dns] resolver`: the next query for the underlying network's
     * resolvers. Blocks until there is one (call it from a thread of its
     * own); null once the node has stopped.
     */
    external fun dnsQuery(handle: Long): DnsQuery?

    /** The answer to [dnsQuery]'s query [id], as `rawQuery` gave it; null if it failed. */
    external fun dnsAnswer(handle: Long, id: Long, answer: ByteArray?)
}

/** A query for the underlying network's resolvers, as an app sent it to Weft's. */
@Suppress("ArrayInDataClass")
data class DnsQuery(val id: Long, val msg: ByteArray)

/**
 * What a profile's TUN device needs. Prefixes as "fd00::2/64". Equal if the
 * contents are (not the same arrays), so that a new state only sets the VPN
 * up anew if it needs to.
 */
data class Interface(
    val name: String,
    val addresses: Array<String>,
    val routes: Array<String>,
    val mtu: Int,
    /** With `[dns] resolver`: Weft's resolver addresses, our DNS servers. */
    val dns: Array<String>,
) {
    override fun equals(other: Any?): Boolean =
        other is Interface &&
            name == other.name &&
            addresses.contentEquals(other.addresses) &&
            routes.contentEquals(other.routes) &&
            mtu == other.mtu &&
            dns.contentEquals(other.dns)

    override fun hashCode(): Int =
        listOf(name, addresses.contentHashCode(), routes.contentHashCode(), mtu, dns.contentHashCode())
            .hashCode()
}

/** An invite: the server, the CA's fingerprint, whether it has an enrollment code. */
data class InviteInfo(val server: String, val ca: String?, val code: Boolean)

/**
 * How an enrollment goes on: done with [state]; or, kept as [handle], the
 * user signs in at [url] and enters the code, or (neither) waits for
 * approval; or it failed with [error], and [again] another code may be tried.
 */
data class Progress(val handle: Long, val url: String?, val state: String?, val error: String?, val again: Boolean)

/** An enrolled profile's state, for the user. [notAfter]: Unix seconds. */
@Suppress("ArrayInDataClass")
data class Summary(
    val server: String,
    val name: String,
    val addresses: Array<String>,
    val groups: Array<String>,
    val notAfter: Long,
    val valid: Boolean,
    val removed: Boolean,
)

/** What an enrollment thread tells the app. */
data class Event(val kind: Int, val state: String?, val text: String?, val id: Long, val time: Long) {
    companion object {
        /** Store [state], then call [Weft.stored]. */
        const val STORE = 1
        /** A notice for the user: [text], with [id] and [time]. */
        const val NOTICE = 2
        /** The user has to sign in again. */
        const val REAUTH = 3
    }
}
