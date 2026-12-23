package dev.nefario.weft

import org.json.JSONArray
import org.json.JSONObject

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
     * enrolled one with its [state] and [routes], the user's decisions on
     * what its network offers, see [decide]), and says what its TUN
     * device needs. Throws IllegalArgumentException with the reason if
     * it's not valid.
     */
    external fun inspect(profile: String, state: String?, routes: String?): Interface

    /**
     * Runs a node on [tunFd], a TUN device from VpnService.Builder, which
     * this takes over (ParcelFileDescriptor.detachFd()). [dnsServers]: the
     * underlying network's, for host names in the profile, unless it sets
     * dns_servers. Returns a handle; throws IOException if it can't start.
     * With a [state], the handle is also that of the node's enrollment
     * thread (see [event]). [routes] as for [inspect].
     */
    external fun start(profile: String, state: String?, routes: String?, tunFd: Int, dnsServers: Array<String>): Long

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
     * thread). [machine]: the user agreed that the server manages it, which
     * an invite for a machine needs ([InviteInfo.machine]). Throws
     * IOException if the server refuses.
     */
    external fun enroll(invite: String, name: String, machine: Boolean): Progress

    /**
     * What a profile enrolled as a machine starts with as its decisions
     * (see [decide]): only with these does it take the server's firewall
     * rules, and its routes and DNS zones without asking.
     */
    external fun machineDecisions(): String

    /** Goes on with the sign-in page's [code], or without one: approved meanwhile? Blocks. */
    external fun collect(handle: Long, code: String?): Progress

    /** Forgets an enrollment in progress. */
    external fun cancel(handle: Long)

    external fun summary(state: String): Summary

    /** The local part of an enrolled profile: everything outbound, inbound only replies and pings. */
    external fun defaultProfile(): String

    /**
     * The routes, DNS zones and segments an enrolled profile's network
     * offers, and what became of them with the decisions [routes] (JSON, see
     * [Offer.parse]).
     */
    external fun offers(profile: String, state: String, routes: String?): String

    /**
     * The decisions [routes] (null: none yet) with [names] (routes'
     * prefixes and zones, see [Offer.name]) accepted, or rejected: what
     * [inspect] and [start] take. Throws IllegalArgumentException if they
     * don't parse.
     */
    external fun decide(routes: String?, names: Array<String>, accept: Boolean): String

    /** A profile's own inbound firewall rules (JSON, see [InboundRule.parse]). */
    external fun inboundRules(profile: String): String

    /**
     * The profile with another inbound rule: [proto] is tcp, udp, icmp or
     * any; no [port] ("53317" or "8000-8999"): every port; [groups]
     * separated by commas, null: everyone. Throws IllegalArgumentException
     * if that isn't a rule.
     */
    external fun addInboundRule(profile: String, proto: String, port: String?, groups: String?): String

    /** The profile without the rule at [index] in [inboundRules]. */
    external fun removeInboundRule(profile: String, index: Int): String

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

    /**
     * Asks the enrollment server for a new configuration now: "updated" (its
     * state came as [Event.STORE], stored already), "unchanged", or
     * "too_soon" (asked less than a minute before). Blocks; throws
     * IOException if the server can't be asked.
     */
    external fun refresh(handle: Long): String

    /** Finishes signing in again with the page's code. Blocks. */
    external fun reauthCode(handle: Long, code: String): Progress

    /**
     * With `[dns] resolver`: the next query for the underlying network's
     * resolvers. Blocks until there is one (call it from a thread of its
     * own); null once the node has stopped.
     */
    external fun dnsQuery(handle: Long): DnsQuery?

    /**
     * With `[dns] resolver`: its zones, the bundle's zones left out, and its
     * counters, as JSON (see [DnsStatus]); null without. Blocks for a moment
     * at most: not on the main thread.
     */
    external fun dnsStatus(handle: Long): String?

    /** The answer to [dnsQuery]'s query [id], as `rawQuery` gave it; null if it failed. */
    external fun dnsAnswer(handle: Long, id: Long, answer: ByteArray?)
}

/** A query for the underlying network's resolvers, as an app sent it to Weft's. */
@Suppress("ArrayInDataClass")
data class DnsQuery(val id: Long, val msg: ByteArray)

/** Weft's DNS resolver: its zones and its counters (`weft status dns`). */
data class DnsStatus(val zones: List<Zone>, val counters: Map<String, Long>) {
    data class Zone(val zones: List<String>, val servers: List<Server>, val fallback: Boolean)

    /** [overlay]: asked through Weft. */
    data class Server(val address: String, val overlay: Boolean)

    companion object {
        /** From [Weft.dnsStatus]'s JSON; null if it doesn't parse. */
        fun parse(json: String): DnsStatus? = runCatching {
            val o = JSONObject(json)
            fun strings(a: JSONArray?) = (0 until (a?.length() ?: 0)).map { a!!.getString(it) }
            fun <T> objects(a: JSONArray?, f: (JSONObject) -> T) =
                (0 until (a?.length() ?: 0)).map { f(a!!.getJSONObject(it)) }
            val zones = objects(o.optJSONArray("zones")) { z ->
                Zone(
                    strings(z.optJSONArray("zones")),
                    objects(z.optJSONArray("servers")) { Server(it.getString("address"), it.optBoolean("overlay")) },
                    z.optBoolean("fallback", true),
                )
            }
            val c = o.optJSONObject("counters")
            val counters = c?.keys()?.asSequence()?.associateWith { c.optLong(it) }.orEmpty()
            DnsStatus(zones, counters)
        }.getOrNull()
    }
}

/**
 * What an enrolled profile's network offers: a route to [name], a prefix,
 * through the node at [via]; or, with [zone], DNS servers of its own, [via],
 * for the names in the zone [name]; or, with [segment], what that segment
 * carries: multicast or broadcast to [via], between the segment's devices
 * ([name] is then "segment=destination"). [state]: accepted (used), rejected,
 * undecided (not used until the user decides) or left_out (for [reason]).
 * [public]: it takes the place of something on the Internet, public
 * addresses or names.
 */
data class Offer(
    val name: String,
    val zone: Boolean,
    val via: String,
    val state: String,
    val public: Boolean,
    val reason: String?,
    val segment: String? = null,
) {
    /** A default route: all of the device's traffic. */
    val default: Boolean get() = name.endsWith("/0")

    companion object {
        const val ACCEPTED = "accepted"
        const val REJECTED = "rejected"
        const val UNDECIDED = "undecided"
        const val LEFT_OUT = "left_out"

        /** From [Weft.offers]'s JSON, routes, zones, segments; empty if it doesn't parse. */
        fun parse(json: String): List<Offer> = runCatching {
            val all = JSONObject(json)
            fun offers(key: String, name: (JSONObject) -> String, via: (JSONObject) -> String): List<Offer> {
                val a = all.getJSONArray(key)
                return (0 until a.length()).map {
                    val o = a.getJSONObject(it)
                    Offer(
                        name(o),
                        key == "zones",
                        via(o),
                        o.getString("state"),
                        o.optBoolean("public"),
                        if (o.has("reason")) o.getString("reason") else null,
                        if (key == "segments") o.getString("segment") else null,
                    )
                }
            }
            offers("routes", { it.getString("prefix") }) { it.getString("via") } +
                offers("zones", { it.getString("zone") }) {
                    it.getJSONArray("servers").join(", ").replace("\"", "")
                } +
                offers("segments", { it.getString("segment") + "=" + it.getString("destination") }) {
                    it.getString("destination")
                }
        }.getOrDefault(emptyList())
    }
}

/**
 * An inbound firewall rule of a profile: [proto] to [port] (null: every
 * one) from the [groups] or addresses in [cidrs] (both null: from
 * everyone), to this device, or the networks [localCidrs] behind it.
 */
data class InboundRule(
    val proto: String,
    val port: String?,
    val groups: List<String>?,
    val cidrs: List<String>?,
    val localCidrs: List<String>?,
) {
    companion object {
        /** From [Weft.inboundRules]'s JSON. */
        fun parse(json: String): List<InboundRule> {
            fun strings(o: JSONObject, key: String): List<String>? =
                o.optJSONArray(key)?.let { a -> (0 until a.length()).map { a.getString(it) } }
            val rules = JSONArray(json)
            return (0 until rules.length()).map {
                val o = rules.getJSONObject(it)
                InboundRule(
                    o.getString("proto"),
                    if (o.has("port")) o.getString("port") else null,
                    strings(o, "groups"),
                    strings(o, "cidrs"),
                    strings(o, "local_cidrs"),
                )
            }
        }
    }
}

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

/**
 * An invite: the server, the CA's fingerprint, whether it has an enrollment
 * code, and whether it's for a machine, whose firewall the server manages.
 */
data class InviteInfo(val server: String, val ca: String?, val code: Boolean, val machine: Boolean)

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
    /** The network's name (its CA's); empty if it has none. */
    val network: String,
    /** The device's name, in its certificate. */
    val name: String,
    val addresses: Array<String>,
    val groups: Array<String>,
    val notAfter: Long,
    val valid: Boolean,
    val removed: Boolean,
    /** A machine: the server manages its firewall, routes and DNS zones. */
    val machine: Boolean,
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
