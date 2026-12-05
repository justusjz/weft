package dev.nefario.weft;

// The Kotlin data class's constructor: (String, String[], String[], int).
public class Interface {
    public final String name;
    public final String[] addresses;
    public final String[] routes;
    public final int mtu;

    public Interface(String name, String[] addresses, String[] routes, int mtu) {
        this.name = name;
        this.addresses = addresses;
        this.routes = routes;
        this.mtu = mtu;
    }
}
