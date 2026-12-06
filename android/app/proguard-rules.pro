# Layer 1: release builds are shrunk, optimised and renamed by R8.

# Every class lands in one flat package with a meaningless name, so the code no longer
# shows where the security checks live.
-repackageclasses 'o'
-allowaccessmodification
-overloadaggressively

# The native bridge is the only class kept by name: JNI_OnLoad in libcore binds its methods
# with RegisterNatives, by class and method name. Its method names are single letters.
-keep class com.example.demo.n.N {
    static native <methods>;
}

# Logs can name the checks: remove every android.util.Log call from release builds.
-assumenosideeffects class android.util.Log {
    public static int v(...);
    public static int d(...);
    public static int i(...);
    public static int w(...);
    public static int e(...);
    public static int wtf(...);
    public static int println(...);
    public static boolean isLoggable(java.lang.String, int);
}
-assumenosideeffects class java.lang.Throwable {
    public void printStackTrace();
}
