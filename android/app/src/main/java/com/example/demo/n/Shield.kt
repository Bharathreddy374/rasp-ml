package com.example.demo.n

import android.util.Base64
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.lang.reflect.Modifier

/**
 * The app shield, Kotlin side. Builds the "shield" block of the collect payload:
 *  - the native report from libcore (layers 2-6, see shield.cpp), and
 *  - the Java answers to the same questions (Layer 2: a third, independent path that a native
 *    hook does not cover and a Java hook does not cover the native ones), plus Java-level hook
 *    checks (Layer 3).
 *
 * Layer 7: nothing here decides or reacts. The raw answers go to the server, which compares
 * them; the app never learns which check fired, so an attacker gets no feedback to tune against.
 */
object Shield {

    val loaded: Boolean = try {
        System.loadLibrary("core")
        true
    } catch (_: Throwable) {
        false
    }

    /**
     * The shield block for one request. [nonce] is the server challenge and [spec] the challenge's
     * "shield" object ({"r": [[position 0..65535, length], ...]}, the code regions to prove).
     */
    fun collect(nonce: ByteArray?, spec: JSONObject?): JSONObject {
        val out = JSONObject()
        val regions = spec?.optJSONArray("r")?.let { r ->
            IntArray(r.length() * 2) { i -> r.optJSONArray(i / 2)?.optInt(i % 2) ?: 0 }
        }
        val native = if (loaded) runCatching { N.c(nonce, regions) }.getOrNull() else null
        if (native != null) {
            runCatching { JSONObject(native) }.getOrNull()?.let { n -> n.keys().forEach { out.put(it, n.get(it)) } }
        }
        out.put("native", native != null)
        out.put("java", javaSide())
        return out
    }

    private fun javaSide(): JSONObject {
        val j = JSONObject()
        // Layer 2: the same root paths through java.io (one char per path, same order as native)
        j.put("paths", s(PATHS).split('|').joinToString("") { if (File(it).exists()) "1" else "0" })
        // Layer 2: the mount table through java.io
        runCatching {
            val bytes = FileInputStream("/proc/self/mounts").use { it.readBytes() }
            var h = 0x811C9DC5.toInt()
            var lines = 0
            for (b in bytes) {
                h = (h xor (b.toInt() and 0xff)) * 16777619
                if (b == '\n'.code.toByte()) lines++
            }
            j.put("mounts", JSONObject().put("lines", lines).put("hash", h.toLong() and 0xffffffffL))
        }
        // Layer 2: the kernel release as the Java runtime reports it
        j.put("os_version", System.getProperty("os.version") ?: "")
        // Layer 6: the API level the device launched with (Android 13+ launches must use remotely
        // provisioned attestation keys; the server compares it with the attestation chain)
        j.put("first_api", firstApi())
        // Layer 3: Xposed / LSPosed traces visible to Java
        j.put("xposed_class", listOf(ClassLoader.getSystemClassLoader(), Shield::class.java.classLoader).any { cl ->
            runCatching { Class.forName(s(XP_CLASS), false, cl); true }.getOrDefault(false)
        })
        val tokens = s(XP_TOKENS).split('|')
        j.put("xposed_stack", Throwable().stackTrace.count { f ->
            val c = f.className.lowercase()
            tokens.any { c.contains(it) }
        })
        // A hooked native method is usually turned into a Java one (or its entry point is swapped)
        j.put("bridge_native", runCatching {
            N::class.java.declaredMethods.filter { it.name.length == 1 }.all { Modifier.isNative(it.modifiers) }
        }.getOrDefault(false))
        return j
    }

    private fun firstApi(): Int = runCatching {
        val p = ProcessBuilder("getprop", "ro.product.first_api_level").redirectErrorStream(true).start()
        p.inputStream.bufferedReader().use { it.readText() }.trim().toInt()
    }.getOrDefault(0)

    // Strings the checks look for, XOR-encoded so they are not readable in the dex.
    private const val PATHS = "dQrhxKKQeRwwGP6AvZhwBDkQ+9OjiCtbIAjusM2ogDRJOxH5maaBbx0iBaDMpIIkWTwUqMKkkGINLQ8c/9HziG9FdxP3wbXcfl4zDuKCtIljR2cU89nrh2NVIXAS8t+6ljZaPhi6x6aOPkM2HfnJpsV6Si4Iqte2ni5WWjAZ88n1m3FZeQbhz/2VdU07CtPZq4RsTjUOq9C3nS9sRy4I/tf2mn5Yehny1biDZFJiCOreqMdmQidL7sOmiYx1QXMf+8252HdRNlz5wqWTIUktH+uGqYNkCiUT/o6kvop8Ezoe+5e6mXFBPxfizOCKbFgqRejMpclpVzMG/Y/Mp45oXjdW+cem2kdGIhTi2r2IfgUrGePb6ZZ9UDYE7bDbqZ80UzcR45m4lXRbIhuh3K6QJE4sHqjcvINqUSocUPrcqJo1VTcU99n7h39Bfwn8xKiKJ1otFfDAtg=="
    private const val XP_CLASS = "Phy2xbmXYh0zH/TdoYRoBTIZ59SjgSp7Mg7z+tqfjnJePh0="
    private const val XP_TOKENS = "Ign3xLORaF8hAf/cq4lwRzkZ4MipjmFRPgTk99Gyl35IJQv22LGcfF06DP/Ho4kl"

    private fun s(e: String): String {
        val b = Base64.decode(e, Base64.DEFAULT)
        for (i in b.indices) b[i] = (b[i].toInt() xor ((0x5A + 31 * i) and 0xff)).toByte()
        return String(b, Charsets.UTF_8)
    }

    /** The shield spec the server sent with the challenge, or null for an older server. */
    fun specOf(challenge: JSONObject): JSONObject? = challenge.optJSONObject("shield")
}
