package dev.nefario.weft;

// The Kotlin data class's constructor: (int, String?, String?, long, long).
public class Event {
    public final int kind;
    public final String state;
    public final String text;
    public final long id;
    public final long time;

    public Event(int kind, String state, String text, long id, long time) {
        this.kind = kind;
        this.state = state;
        this.text = text;
        this.id = id;
        this.time = time;
    }
}
