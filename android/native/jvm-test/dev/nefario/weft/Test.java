package dev.nefario.weft;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

public class Test {
    static void check(boolean ok, String what) {
        if (!ok) {
            throw new AssertionError(what);
        }
        System.out.println("ok: " + what);
    }

    public static void main(String[] args) throws Exception {
        System.loadLibrary("weft_android");
        String profile = Files.readString(Path.of(args[0]));

        Interface i = Weft.inspect(profile);
        check(i.name.equals("phone"), "name " + i.name);
        check(Arrays.equals(i.addresses, new String[] {"fd00::2/64"}), "addresses " + Arrays.toString(i.addresses));
        check(Arrays.equals(i.routes, new String[] {"fd00::/64", "192.168.1.0/24"}), "routes " + Arrays.toString(i.routes));
        check(i.mtu == 1280, "mtu " + i.mtu);

        try {
            Weft.inspect("this is not TOML");
            check(false, "a broken profile is rejected");
        } catch (IllegalArgumentException e) {
            check(e.getMessage().contains("TOML"), "a broken profile is rejected: " + e.getMessage());
        }
        try {
            Weft.start(profile, -1, new String[] {"192.0.2.53"});
            check(false, "no TUN device is rejected");
        } catch (java.io.IOException e) {
            check(true, "no TUN device is rejected: " + e.getMessage());
        }
        Weft.networkChanged(42, new String[] {"192.0.2.53"});
        Weft.stop(42);
        check(Weft.await(42) == null, "unknown handles do nothing");
    }
}
