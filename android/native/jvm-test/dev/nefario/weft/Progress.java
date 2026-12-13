package dev.nefario.weft;

// The Kotlin data class's constructor: (long, String?, String?, String?, boolean).
public class Progress {
    public final long handle;
    public final String url;
    public final String state;
    public final String error;
    public final boolean again;

    public Progress(long handle, String url, String state, String error, boolean again) {
        this.handle = handle;
        this.url = url;
        this.state = state;
        this.error = error;
        this.again = again;
    }
}
