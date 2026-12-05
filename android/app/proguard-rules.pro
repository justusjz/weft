# The JNI bridge creates Interface through its constructor, and looks the
# native methods up by name.
-keep class dev.nefario.weft.Interface { <init>(...); }
-keep class dev.nefario.weft.Weft { native <methods>; }
