// Weft for iOS: the interface of ios/native, used through ios/Shared/Weft.swift.
//
// Functions that return a string return JSON, for the caller to free with
// weft_string_free: {"ok": <result>}, or {"error": "<why>"}. The comments
// below give the result. Strings that go in may be NULL where it says so.
// Those that say they block belong on a thread of their own.
//
// `state` and `routes` are an enrolled profile's state and the user's
// decisions on its network's routes and DNS zones; both NULL for one that
// isn't enrolled, `routes` also before the first decision.

#ifndef WEFT_H
#define WEFT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __clang__
#pragma clang assume_nonnull begin
#else
#define _Nullable
#endif

void weft_string_free(char *_Nullable text);

// Once, before anything else: where this process writes why Weft ended it (a
// bug: a panic), and where its log goes. `level`: 0 for a panic, then 1
// (error), 2 (warning), 3 (info), 4 (debug) and 5 (trace); called from any
// thread.
void weft_init(const char *_Nullable crash_file, void (*log)(int level, const char *text));

// --- Nodes

// Checks a profile, and says what its tunnel needs: {"name", "addresses",
// "routes", "mtu", "dns", "zones"}. Prefixes as "fd00::2/64". "dns": with
// [dns] resolver, the addresses of Weft's resolver, for "zones".
char *weft_inspect(const char *profile, const char *_Nullable state, const char *_Nullable routes);

// Runs a node: its handle. The tunnel must be set up already (the resolver
// binds to its addresses). `dns_servers`: the network's, one per line, used
// for host names unless the profile has its own; link-local ones with their
// interface's index ("fe80::1%4"). With a state, the handle is also that of
// its enrollment thread (see weft_event).
char *weft_start(const char *profile, const char *_Nullable state, const char *_Nullable routes,
                 const char *dns_servers);

// The network under the node changed; `dns_servers` as above.
void weft_network_changed(int64_t handle, const char *dns_servers);

// Tells the peers, and stops; returns right away.
void weft_stop(int64_t handle);

// Blocks until the node has stopped, and releases it: null after weft_stop,
// otherwise why.
char *weft_wait(int64_t handle);

// --- Packets

typedef struct WeftPackets WeftPackets;

// The node's end of the tunnel; NULL if it isn't running. Any thread may use
// it, until it's freed.
WeftPackets *_Nullable weft_packets_open(int64_t handle);

// An IP packet from the system, to the node; false if it was dropped.
bool weft_packets_send(const WeftPackets *packets, const uint8_t *data, size_t len);

// The node's next IP packet for the system: its length; 0 if there is none
// right now (without `wait`), -1 once the node has ended (see weft_wait).
// With `wait`, blocks. `data` must be initialized.
ptrdiff_t weft_packets_receive(const WeftPackets *packets, uint8_t *data, size_t len, bool wait);

void weft_packets_free(WeftPackets *_Nullable packets);

// --- DNS, with [dns] resolver

// Blocks until there is a query for the network's own DNS servers (a zone's
// didn't know the name): {"id", "name", "type", "class"}; null once the node
// has stopped. Each gets an answer with weft_dns_answer.
char *weft_dns_next(int64_t handle);

// The answer: `rcode` (0: no error, 3: no such name; negative: failed), and
// the records as JSON: [{"name", "type", "class", "ttl", "data": [bytes]}].
void weft_dns_answer(int64_t handle, uint64_t id, int rcode, const char *_Nullable records);

// The zones, and the counters, as "dns" in `weft
// status --json`; null without a resolver. Blocks for a moment.
char *weft_dns_status(int64_t handle);

// --- Enrollment

// {"server", "ca" (or null), "code", "machine"}
char *weft_read_invite(const char *invite);

// Starts enrolling this device; blocks. Done: {"state"}; the user signs in,
// and enters the code the page shows: {"handle", "url"}; waiting for
// approval: {"handle"}; failed: {"error", "again", "handle"}, `again` if
// another code may be tried. `machine`: the user agreed that the server
// manages the device, which an invite for a machine needs.
char *weft_enroll(const char *invite, const char *name, bool machine);

// Goes on with the code, or without one: approved meanwhile? Blocks.
char *weft_collect(int64_t handle, const char *_Nullable code);

void weft_cancel(int64_t handle);

// {"server", "network", "name", "addresses", "groups", "notAfter" (Unix
// seconds), "valid", "removed", "machine"}
char *weft_summary(const char *state);

// The local part of an enrolled profile.
char *weft_default_profile(void);

// The routes and DNS zones the network offers, what its segments carry, and
// what became of it:
// {"routes": [{"prefix", "via", "state", "public", "reason"}], "zones":
// [{"zone", "servers", "state", "public", "reason"}], "segments":
// [{"segment", "destination", "state", "reason"}]}, with the "state"
// "accepted", "rejected", "undecided" or "left_out".
char *weft_offers(const char *profile, const char *_Nullable state, const char *_Nullable routes);

// The decisions `routes`, with `names` (routes' prefixes, zones and
// <segment>=<destination>, one per line) accepted, or rejected.
char *weft_decide(const char *_Nullable routes, const char *names, bool accept);

// A profile's own inbound firewall rules: [{"proto", "port", "groups",
// "cidrs", "local_cidrs"}], all but "proto" only if given.
char *weft_inbound_rules(const char *profile);

// The profile with another inbound rule: "proto" is tcp, udp, icmp or any;
// no `port`: every port; `groups`, separated by commas, null: everyone.
char *weft_add_inbound_rule(const char *profile, const char *proto, const char *_Nullable port,
                            const char *_Nullable groups);

// The profile without the rule at `index` in `weft_inbound_rules`.
char *weft_remove_inbound_rule(const char *profile, size_t index);

// The decisions (`routes`) of a profile that enrolled as a machine: only with
// these does it take the server's firewall rules, and routes and
// zones without asking.
char *weft_machine_decisions(void);

// Runs the enrollment thread alone: its handle. Never while a node runs with
// the same profile: both would renew.
char *weft_start_enrollment(const char *profile, const char *state);

// weft_event says when it has ended.
void weft_stop_enrollment(int64_t handle);

// Blocks until the enrollment thread has something: {"kind": "store",
// "state"} (store it, then call weft_stored, which it waits for), {"kind":
// "notice", "id", "time", "text"}, {"kind": "reauth"} (the user has to sign
// in again); null once it has ended.
char *weft_event(int64_t handle);

// The last event's state is stored, or not, because of `error`.
void weft_stored(int64_t handle, const char *_Nullable error);

// Starts signing in again: where. Blocks.
char *weft_reauth(int64_t handle);

// Finishes it: {}, or {"error", "again"}. Blocks.
char *weft_reauth_code(int64_t handle, const char *code);

// Asks the server for a new configuration now: "updated", "unchanged" or
// "too_soon". Blocks.
char *weft_refresh(int64_t handle);

#ifdef __clang__
#pragma clang assume_nonnull end
#endif

#endif
