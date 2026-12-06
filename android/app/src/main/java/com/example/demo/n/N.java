package com.example.demo.n;

/**
 * The native bridge: the only class kept by name in release builds. libcore's JNI_OnLoad binds
 * these with RegisterNatives, so the library exports no Java_ symbols that name the checks.
 *   a()  catalogue probe report (JSON)
 *   b()  empty call, for JNI timing
 *   c()  shield report (JSON): independent paths, hooks, guards, kernel, proof of code
 */
public final class N {
    private N() {}

    public static native String a();

    public static native void b();

    public static native String c(byte[] nonce, int[] regions);
}
