package dev.nefario.weft;

// The Kotlin data class's constructor: (String, String?, boolean).
public class InviteInfo {
    public final String server;
    public final String ca;
    public final boolean code;

    public InviteInfo(String server, String ca, boolean code) {
        this.server = server;
        this.ca = ca;
        this.code = code;
    }
}
