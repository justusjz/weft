package dev.nefario.weft;

// What the Kotlin object Weft declares, for testing the bridge on a host JVM.
public class Weft {
    public static native Interface inspect(String profile, String state, String routes);
    public static native long start(String profile, String state, String routes, int tunFd, String[] dnsServers) throws java.io.IOException;
    public static native void networkChanged(long handle, String[] dnsServers);
    public static native void stop(long handle);
    public static native String await(long handle);

    public static native InviteInfo readInvite(String invite);
    public static native Progress enroll(String invite, String name, boolean machine) throws java.io.IOException;
    public static native Progress collect(long handle, String code) throws java.io.IOException;
    public static native void cancel(long handle);
    public static native Summary summary(String state);
    public static native String defaultProfile();
    public static native String offers(String profile, String state, String routes);
    public static native String decide(String routes, String[] names, boolean accept);
    public static native String machineDecisions();
    public static native String inboundRules(String profile);
    public static native String addInboundRule(String profile, String proto, String port, String groups);
    public static native String removeInboundRule(String profile, int index);
    public static native long startEnrollment(String profile, String state);
    public static native void stopEnrollment(long handle);
    public static native Event event(long handle);
    public static native void stored(long handle, String error);
    public static native String reauth(long handle) throws java.io.IOException;
    public static native Progress reauthCode(long handle, String code);
    public static native DnsQuery dnsQuery(long handle);
    public static native void dnsAnswer(long handle, long id, byte[] answer);
}
