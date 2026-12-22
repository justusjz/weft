package dev.nefario.weft;

// The Kotlin data class's constructor.
public class Summary {
    public final String server;
    public final String network;
    public final String name;
    public final String[] addresses;
    public final String[] groups;
    public final long notAfter;
    public final boolean valid;
    public final boolean removed;
    public final boolean machine;

    public Summary(String server, String network, String name, String[] addresses, String[] groups,
            long notAfter, boolean valid, boolean removed, boolean machine) {
        this.server = server;
        this.network = network;
        this.name = name;
        this.addresses = addresses;
        this.groups = groups;
        this.notAfter = notAfter;
        this.valid = valid;
        this.removed = removed;
        this.machine = machine;
    }
}
