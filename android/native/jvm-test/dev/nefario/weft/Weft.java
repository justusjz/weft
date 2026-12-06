package dev.nefario.weft;

// What the Kotlin object Weft declares, for testing the bridge on a host JVM.
public class Weft {
    public static native Interface inspect(String profile);
    public static native long start(String profile, int tunFd, String[] dnsServers) throws java.io.IOException;
    public static native void networkChanged(long handle, String[] dnsServers);
    public static native void stop(long handle);
    public static native String await(long handle);
}
