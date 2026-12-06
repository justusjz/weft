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
     * Checks a profile (a Weft configuration with its keys inline), and says
     * what its TUN device needs. Throws IllegalArgumentException with the
     * reason if it's not valid.
     */
    external fun inspect(profile: String): Interface

    /**
     * Runs a node on [tunFd], a TUN device from VpnService.Builder, which
     * this takes over (ParcelFileDescriptor.detachFd()). [dnsServers]: the
     * underlying network's, for host names in the profile, unless it sets
     * dns_servers. Returns a handle; throws IOException if it can't start.
     */
    external fun start(profile: String, tunFd: Int, dnsServers: Array<String>): Long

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
}

/** What a profile's TUN device needs. Prefixes as "fd00::2/64". */
@Suppress("ArrayInDataClass")
data class Interface(
    val name: String,
    val addresses: Array<String>,
    val routes: Array<String>,
    val mtu: Int,
)
