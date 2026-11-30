# libsignal and SQLCipher are called through JNI: keep the classes native code looks up.
-keep class org.signal.libsignal.** { *; }
-keep class net.zetetic.** { *; }
-keep class org.maplibre.** { *; }
-dontwarn org.signal.libsignal.**
-dontwarn javax.annotation.**
-dontwarn com.google.errorprone.annotations.**
-dontwarn org.codehaus.mojo.animal_sniffer.**
# Strip verbose, debug, and info logging from release builds entirely.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
}
