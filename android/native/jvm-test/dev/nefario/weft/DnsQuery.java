package dev.nefario.weft;

// The Kotlin data class's constructor: (long, byte[]).
public class DnsQuery {
    public final long id;
    public final byte[] msg;

    public DnsQuery(long id, byte[] msg) {
        this.id = id;
        this.msg = msg;
    }
}
