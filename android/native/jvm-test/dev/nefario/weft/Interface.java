package dev.nefario.weft;

// The Kotlin data class's constructor: (String, String[], String[], int, String[]).
public class Interface {
    public final String name;
    public final String[] addresses;
    public final String[] routes;
    public final int mtu;
    public final String[] dns;

    public Interface(String name, String[] addresses, String[] routes, int mtu, String[] dns) {
        this.name = name;
        this.addresses = addresses;
        this.routes = routes;
        this.mtu = mtu;
        this.dns = dns;
    }
}
