# The JNI bridge (android/native/src/lib.rs) creates these by class name
# through their constructors, and looks the native methods up by name: every
# class it names in `new_object` must be listed here (CI checks it with
# .github/scripts/check-jni-keep.sh).
-keep class dev.nefario.weft.Interface { <init>(...); }
-keep class dev.nefario.weft.InviteInfo { <init>(...); }
-keep class dev.nefario.weft.Progress { <init>(...); }
-keep class dev.nefario.weft.Summary { <init>(...); }
-keep class dev.nefario.weft.Event { <init>(...); }
-keep class dev.nefario.weft.DnsQuery { <init>(...); }
-keep class dev.nefario.weft.Weft { native <methods>; }
