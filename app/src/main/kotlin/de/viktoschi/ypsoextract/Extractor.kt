package de.viktoschi.ypsoextract

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Arrays
import java.util.Collections
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit

class ExtractionException(message: String) : Exception(message)

data class ExtractionResult(
    val serial: String,
    val mac: String,
    val createdAt: String,
    val capturedAt: String,
    val expiresAt: String,
    val fingerprint: String,
    val appVersion: String,
    val rebootCounter: Int?,
    val fileName: String,
    val uri: Uri,
    val jsonText: String
)

data class Precheck(
    val abiOk: Boolean,
    val rootOk: Boolean,
    val rootDetail: String,
    val camapsInstalled: Boolean,
    val camapsPackage: String?,
    val camapsVersion: String?,
    val ready: Boolean
)

/** Runs commands through the root shell (`su -c`). */
object SuShell {

    data class Result(val code: Int, val output: String, val timedOut: Boolean = false) {
        val ok: Boolean get() = code == 0 && !timedOut
    }

    fun quote(s: String): String = "'" + s.replace("'", "'\\''") + "'"

    fun run(cmd: String, timeoutMs: Long = 15_000): Result {
        val process: Process = try {
            ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start()
        } catch (e: IOException) {
            return Result(-127, "su nicht gefunden: ${e.message}")
        }
        val buffer = StringBuilder()
        val reader = Thread {
            try {
                process.inputStream.bufferedReader(Charsets.UTF_8).use { r ->
                    r.forEachLine { line -> synchronized(buffer) { buffer.append(line).append('\n') } }
                }
            } catch (_: Exception) {
            }
        }.apply {
            isDaemon = true
            start()
        }
        val finished = try {
            process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!finished) {
            process.destroyForcibly()
            try { reader.join(1000) } catch (_: InterruptedException) {}
            return Result(-1, synchronized(buffer) { buffer.toString() }, timedOut = true)
        }
        try { reader.join(2000) } catch (_: InterruptedException) {}
        return Result(process.exitValue(), synchronized(buffer) { buffer.toString() })
    }

    fun out(cmd: String, timeoutMs: Long = 15_000): String = run(cmd, timeoutMs).output.trim()
}

object KeyExtractor {

    const val CAMAPS_PREFIX = "com.camdiab.fx_alert"
    const val CAMAPS_ALIAS = "_androidx_security_master_key_"
    const val FRIDA_VERSION = "17.17.0"
    const val STATE_PREFS = "extract_state"
    const val KEY_PENDING = "pending_bt_was_on"
    const val KEY_PENDING_PKG = "pending_pkg"
    const val TMP_DIR = "/data/local/tmp/ypso-keys"
    const val TESTED_CAMAPS = "1.4(192)/(193)/(195)"

    private const val EOF = "\u0000__EOF__"
    private const val LABEL = "CamAPS FX"

    private data class PkgDetails(val version: String?, val dataDir: String?)

    private data class CamapsInstall(
        val pkg: String,
        val version: String?,
        val dataDir: String?,
        val prefs: List<String>
    )

    private data class Prepared(
        val pkg: String,
        val version: String,
        val prefsFiles: List<String>,
        val runJs: String
    )

    private data class SessionInput(
        val serial: String,
        val mac: String,
        val keyHex: String,
        val createdRaw: String,
        val rebootRaw: String,
        val appVersion: String
    )

    private data class CamapsCandidate(
        val prefs: String,
        val key: String,
        val createdRaw: String,
        val createdMs: Long,
        val rebootRaw: String,
        val order: Int
    )

    fun precheck(ctx: Context): Precheck {
        val abiOk = Build.SUPPORTED_ABIS.contains("arm64-v8a")
        val id = SuShell.run("id", 30_000)
        val rootOk = id.ok && Regex("\\buid=0\\b").containsMatchIn(id.output)
        val rootDetail = when {
            rootOk -> "ok"
            id.timedOut -> "Zeitüberschreitung (Root-Anfrage abgelehnt?)"
            id.output.isBlank() -> "kein su"
            else -> id.output.trim().take(100)
        }
        val camaps = if (rootOk) findCamapsInstall() else null
        return Precheck(
            abiOk = abiOk,
            rootOk = rootOk,
            rootDetail = rootDetail,
            camapsInstalled = camaps != null,
            camapsPackage = camaps?.pkg,
            camapsVersion = camaps?.version,
            ready = abiOk && rootOk && camaps != null
        )
    }

    fun isBluetoothOn(): Boolean {
        val st = SuShell.run("cmd bluetooth_manager get-state 2>/dev/null", 8_000).output
        if (st.contains("STATE_ON")) return true
        if (st.contains("STATE_OFF")) return false
        val d = SuShell.run("dumpsys bluetooth_manager 2>/dev/null | grep -m1 -E '^[[:space:]]*enabled:' || true", 10_000).output
        val m = Regex("enabled:\\s*(true|false)").find(d)
        if (m != null) return m.groupValues[1] == "true"
        val s = SuShell.run("settings get global bluetooth_on 2>/dev/null", 8_000).output.trim().lines().lastOrNull()?.trim()
        return s == "1"
    }

    private fun setBluetooth(enable: Boolean) {
        if (enable) {
            SuShell.run("cmd bluetooth_manager enable >/dev/null 2>&1 || svc bluetooth enable >/dev/null 2>&1", 15_000)
        } else {
            SuShell.run("cmd bluetooth_manager disable >/dev/null 2>&1 || svc bluetooth disable >/dev/null 2>&1", 15_000)
        }
    }

    private fun waitUntil(timeoutMs: Long, cond: () -> Boolean): Boolean {
        val end = System.currentTimeMillis() + timeoutMs
        while (true) {
            if (cond()) return true
            if (System.currentTimeMillis() >= end) return false
            try {
                Thread.sleep(300)
            } catch (_: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
    }

    private fun killByName(name: String) {
        SuShell.run(
            "for p in \$(pidof ${SuShell.quote(name)} 2>/dev/null); do kill -9 \$p 2>/dev/null; done; true",
            5_000
        )
    }

    /** Cleans up after an interrupted run: kills Frida, stops the source app, restores Bluetooth. */
    fun cleanupLeftovers(pkg: String?, restoreBluetooth: Boolean, log: (String) -> Unit): Boolean {
        killByName("frida-inject")
        var gone = true
        if (pkg != null) {
            SuShell.run("am force-stop $pkg", 10_000)
            gone = waitUntil(5_000) { SuShell.out("pidof $pkg", 5_000).isEmpty() }
            if (!gone) {
                killByName(pkg)
                gone = waitUntil(2_000) { SuShell.out("pidof $pkg", 5_000).isEmpty() }
            }
        }
        SuShell.run("rm -f ${SuShell.quote("$TMP_DIR/run.js")}", 5_000)
        var btOk = true
        if (restoreBluetooth) {
            setBluetooth(true)
            btOk = waitUntil(12_000) { isBluetoothOn() }
            if (!btOk) log("Hinweis: Bluetooth ließ sich nicht wieder einschalten - bitte von Hand einschalten.")
        }
        return gone && btOk
    }

    private fun installedCamapsPackages(): List<String> {
        val r = SuShell.run("pm list packages 2>/dev/null", 15_000)
        if (!r.ok) return emptyList()
        return r.output.lineSequence()
            .map { it.trim().removePrefix("package:") }
            .filter { it == CAMAPS_PREFIX || it.startsWith("$CAMAPS_PREFIX.") }
            .distinct()
            .sorted()
            .toList()
    }

    private fun packageDetails(pkg: String): PkgDetails {
        val dumpsys = SuShell.out("dumpsys package $pkg", 20_000)
        val version = Regex("versionName=(\\S+)").find(dumpsys)?.groupValues?.get(1)
            ?.takeIf { it.isNotBlank() && it != "null" }
        val dataDir = Regex("^\\s*dataDir=(/[A-Za-z0-9_./-]+)\\s*$", RegexOption.MULTILINE)
            .find(dumpsys)?.groupValues?.get(1)
        return PkgDetails(version, dataDir)
    }

    private fun camapsPrefs(dataDir: String): List<String> {
        val out = SuShell.run("ls -1 ${SuShell.quote("$dataDir/shared_prefs")} 2>/dev/null", 10_000).output
        return out.lineSequence()
            .map { it.trim() }
            .filter { Regex("^[0-9A-Fa-f]{64}\\.pstore\\.xml$").matches(it) }
            .map { it.removeSuffix(".xml") }
            .sorted()
            .toList()
    }

    private fun newestPrefsMtime(dataDir: String, prefs: List<String>): Long {
        if (prefs.isEmpty()) return 0L
        val args = prefs.joinToString(" ") { SuShell.quote("$dataDir/shared_prefs/$it.xml") }
        return SuShell.out("stat -c %Y $args 2>/dev/null | sort -n | tail -1", 10_000)
            .trim().toLongOrNull() ?: 0L
    }

    private fun findCamapsInstall(): CamapsInstall? {
        val packages = installedCamapsPackages()
        if (packages.isEmpty()) return null
        var best: CamapsInstall? = null
        var bestTime = -1L
        for (pkg in packages) {
            val details = packageDetails(pkg)
            val prefs = details.dataDir?.let { camapsPrefs(it) } ?: emptyList()
            val item = CamapsInstall(pkg, details.version, details.dataDir, prefs)
            if (prefs.isNotEmpty()) {
                val time = newestPrefsMtime(details.dataDir!!, prefs)
                if (best == null || best.prefs.isEmpty() || time > bestTime) {
                    best = item
                    bestTime = time
                }
            } else if (best == null) {
                best = item
            }
        }
        return best
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun sha256OfFileViaRoot(path: String): String? {
        val out = SuShell.run("sha256sum ${SuShell.quote(path)}", 15_000).output
        return Regex("\\b([a-f0-9]{64})\\b").find(out)?.groupValues?.get(1)
    }

    private fun digestFiles(paths: List<String>): Map<String, String>? {
        val result = LinkedHashMap<String, String>()
        for (path in paths) {
            val digest = sha256OfFileViaRoot(path) ?: return null
            result[path] = digest
        }
        return result
    }

    private fun sanitizeSourceValue(value: String): String {
        val cleaned = value.replace(Regex("[^A-Za-z0-9_.:() -]"), "_").take(200)
        return cleaned.ifBlank { "unknown" }
    }

    private fun mapAgentError(raw: String): String {
        val key = raw.trim().lineSequence().firstOrNull()?.take(200) ?: "unbekannt"
        return when {
            key.startsWith("BRIDGE_NOT_READY") -> "Frida-Brücke nicht bereit."
            key.startsWith("CONTEXT_NOT_READY") -> "CamAPS FX wurde nicht rechtzeitig gestartet (Kontext nicht bereit)."
            key.startsWith("BLUETOOTH_NOT_OFF") -> "Bluetooth war beim Start der Extraktion nicht aus."
            key.startsWith("PREFERENCES_MISSING") -> "CamAPS-FX-Preferences nicht gefunden."
            key.startsWith("KEYSET_MISSING") -> "Schlüsselbund (keyset) der CamAPS-FX-App fehlt - nicht unterstützte Version?"
            key.startsWith("MASTER_KEY_MISSING") -> "AndroidKeyStore-Masterkey der CamAPS-FX-App fehlt."
            key.startsWith("NO_SHARED_KEY") ->
                "In CamAPS FX wurde kein sharedKey gefunden - ist die Pumpe in CamAPS FX verbunden und der Key Exchange abgeschlossen?"
            key.startsWith("PREFERENCE_READ_FAILED_") -> "CamAPS-FX-Preferences konnten nicht gelesen werden ($key)."
            else -> "Extraktion fehlgeschlagen: $key"
        }
    }

    private fun readAsset(ctx: Context, name: String): String =
        ctx.assets.open(name).bufferedReader(Charsets.UTF_8).use { it.readText() }

    private fun wrapperJs(configJson: String): String = """(function () {
  var config = $configJson;
  var startedAt = Date.now();
  var finished = false;
  function report(obj) {
    if (finished) return;
    finished = true;
    send({ __ypso: "result", payload: obj });
  }
  function attempt() {
    try {
      globalThis.__ypsoRead(config).then(function (data) {
        report({ ok: true, data: data });
      }, function (err) {
        var msg = String(err && err.message ? err.message : err);
        if (msg.indexOf("CONTEXT_NOT_READY") >= 0 && Date.now() - startedAt < 30000) {
          setTimeout(attempt, 200);
          return;
        }
        report({ ok: false, error: msg });
      });
    } catch (e) {
      report({ ok: false, error: String(e) });
    }
  }
  setTimeout(attempt, 100);
})();
"""

    private fun buildRunJs(agent: String, camapsAgent: String, config: JSONObject): String {
        if (!agent.contains("globalThis.__fridaBridge") || !agent.contains("globalThis.__donorContext")) {
            throw ExtractionException("agent.js unerwartet (Marker fehlt).")
        }
        return agent + "\n;\n" + camapsAgent + "\n;\n" + wrapperJs(config.toString())
    }

    private fun prepareCamaps(ctx: Context, log: (String) -> Unit): Prepared {
        val install = findCamapsInstall()
            ?: throw ExtractionException("CamAPS FX ($CAMAPS_PREFIX.*) ist auf diesem Telefon nicht installiert.")
        val pkg = install.pkg
        val appVersion = install.version
            ?: SuShell.out("dumpsys package $pkg | grep -m1 versionName=")
                .substringAfter("versionName=").trim().ifBlank { "" }
        log("CamAPS FX $appVersion gefunden ($pkg; geprüfte Stände: $TESTED_CAMAPS)")
        val dataDir = install.dataDir ?: throw ExtractionException("dataDir der CamAPS-FX-App nicht gefunden.")
        if (install.prefs.isEmpty()) {
            throw ExtractionException(
                "In CamAPS FX wurde noch kein Pumpenschlüssel gefunden - die Pumpe zuerst in CamAPS FX " +
                    "verbinden und den Key Exchange abwarten."
            )
        }
        val prefsFiles = install.prefs.map { "$dataDir/shared_prefs/$it.xml" }
        for (path in prefsFiles) {
            if (SuShell.run("test -f ${SuShell.quote(path)}").code != 0) {
                throw ExtractionException("CamAPS-FX-Schlüsseldateien nicht lesbar.")
            }
        }
        log("${install.prefs.size} CamAPS-Schlüsseldatei(en) gefunden")
        val config = JSONObject().apply {
            put("package", pkg)
            put("alias", CAMAPS_ALIAS)
            put("preferences", JSONArray(install.prefs))
        }
        val runJs = buildRunJs(readAsset(ctx, "agent.js"), readAsset(ctx, "agent-camaps.js"), config)
        return Prepared(pkg, appVersion, prefsFiles, runJs)
    }

    fun extract(ctx: Context, log: (String) -> Unit): ExtractionResult {
        if (!Build.SUPPORTED_ABIS.contains("arm64-v8a")) {
            throw ExtractionException("Dieses Gerät ist kein arm64-Gerät; frida-inject ist nur für arm64-v8a enthalten.")
        }
        val idRes = SuShell.run("id", 30_000)
        if (!idRes.ok || !Regex("\\buid=0\\b").containsMatchIn(idRes.output)) {
            throw ExtractionException("Root nötig: 'su' lieferte keine Root-Shell (${idRes.output.trim().take(120)}).")
        }
        log("Root: ok")

        val prepared = prepareCamaps(ctx, log)
        val data = executeInjected(ctx, prepared, log)
        log("Schlüssel gelesen; CamAPS FX gestoppt, Bluetooth wiederhergestellt")
        return buildSession(ctx, prepared, data, log)
    }

    private fun executeInjected(ctx: Context, prepared: Prepared, log: (String) -> Unit): JSONObject {
        // Prepare Frida binary and the script for this run.
        val localBin = File(ctx.filesDir, "frida-inject")
        if (!localBin.exists() || localBin.length() == 0L) {
            log("Entpacke frida-inject (einmalig, ca. 53 MB) .")
            ctx.assets.open("frida-inject").use { input ->
                localBin.outputStream().use { output -> input.copyTo(output) }
            }
        }
        val localRun = File(ctx.filesDir, "run.js")
        localRun.writeText(prepared.runJs, Charsets.UTF_8)

        val q = SuShell::quote
        val copyCmd = "mkdir -p ${q(TMP_DIR)} && chmod 700 ${q(TMP_DIR)} && " +
            "cp -f ${q(localBin.absolutePath)} ${q("$TMP_DIR/frida-inject")} && chmod 700 ${q("$TMP_DIR/frida-inject")} && " +
            "cp -f ${q(localRun.absolutePath)} ${q("$TMP_DIR/run.js")} && chmod 600 ${q("$TMP_DIR/run.js")}"
        val copy = SuShell.run(copyCmd, 60_000)
        if (!copy.ok) {
            throw ExtractionException("Hilfsdateien konnten nicht nach $TMP_DIR kopiert werden: ${copy.output.take(200)}")
        }
        val ver = SuShell.run("${q("$TMP_DIR/frida-inject")} --version", 20_000)
        if (!ver.ok || !ver.output.contains(FRIDA_VERSION)) {
            throw ExtractionException("frida-inject lässt sich nicht starten: ${ver.output.trim().take(200)}")
        }
        log("Frida-Inject $FRIDA_VERSION bereit")

        // Lifecycle: stop CamAPS FX, remember its package and Bluetooth state for crash recovery.
        val statePrefs = ctx.getSharedPreferences(STATE_PREFS, Context.MODE_PRIVATE)
        SuShell.run("am force-stop ${prepared.pkg}", 10_000)
        if (!waitUntil(5_000) { SuShell.out("pidof ${prepared.pkg}", 5_000).isEmpty() }) {
            throw ExtractionException("CamAPS FX ließ sich nicht beenden.")
        }
        val digestBefore = digestFiles(prepared.prefsFiles)
            ?: throw ExtractionException("CamAPS-FX-Preferences nicht lesbar.")
        val wasOn = isBluetoothOn()
        statePrefs.edit()
            .putString(KEY_PENDING, if (wasOn) "1" else "0")
            .putString(KEY_PENDING_PKG, prepared.pkg)
            .commit()

        var payload: JSONObject? = null
        var failure: Exception? = null
        var prefsUnchanged = false
        var procRef: Process? = null

        try {
            if (wasOn) {
                log("Schalte Bluetooth aus .")
                setBluetooth(false)
                if (!waitUntil(15_000) { !isBluetoothOn() }) {
                    throw ExtractionException("Bluetooth ließ sich nicht ausschalten.")
                }
            }
            log("Starte CamAPS FX unter Frida .")
            val cmd = "TMPDIR=${q(TMP_DIR)} HOME=${q(TMP_DIR)} ${q("$TMP_DIR/frida-inject")} -f ${prepared.pkg} -s ${q("$TMP_DIR/run.js")}"
            val p = try {
                ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start()
            } catch (e: IOException) {
                throw ExtractionException("su konnte nicht gestartet werden: ${e.message}")
            }
            procRef = p
            val queue = LinkedBlockingQueue<String>()
            val diag = Collections.synchronizedList(mutableListOf<String>())
            Thread {
                try {
                    p.inputStream.bufferedReader(Charsets.UTF_8).use { r ->
                        while (true) {
                            val line = r.readLine() ?: break
                            if (line.contains("\"__ypso\"")) {
                                queue.offer(line)
                            } else if (line.isNotBlank()) {
                                synchronized(diag) {
                                    diag.add(line.take(300))
                                    if (diag.size > 20) diag.removeAt(0)
                                }
                            }
                        }
                    }
                } catch (_: Exception) {
                }
                queue.offer(EOF)
            }.apply {
                isDaemon = true
                start()
            }

            val deadline = System.currentTimeMillis() + 45_000
            var resultLine: String? = null
            while (System.currentTimeMillis() < deadline) {
                val left = deadline - System.currentTimeMillis()
                if (left <= 0) break
                val line = queue.poll(left, TimeUnit.MILLISECONDS) ?: break
                if (line == EOF) break
                resultLine = line
                break
            }
            if (resultLine == null) {
                val detail = synchronized(diag) { diag.joinToString(" | ").take(400) }
                throw ExtractionException(
                    "Keine Antwort vom Extraktor (Zeitüberschreitung oder Fehler)." +
                        if (detail.isNotBlank()) " Ausgabe: $detail" else ""
                )
            }
            val root = try {
                JSONObject(resultLine)
            } catch (_: Exception) {
                throw ExtractionException("Antwort des Extraktors nicht lesbar.")
            }
            val envelope = root.optJSONObject("payload")
                ?: throw ExtractionException("Antwort des Extraktors unvollständig.")
            val inner = envelope.optJSONObject("payload")
                ?: throw ExtractionException("Antwort des Extraktors unvollständig.")
            if (!inner.optBoolean("ok")) {
                throw ExtractionException(mapAgentError(inner.optString("error", "unbekannt")))
            }
            payload = inner.optJSONObject("data")
                ?: throw ExtractionException("Extraktor lieferte keine Daten.")
        } catch (e: Exception) {
            failure = e
        } finally {
            killByName("frida-inject")
            procRef?.let { if (it.isAlive) it.destroyForcibly() }
            SuShell.run("am force-stop ${prepared.pkg}", 10_000)
            var gone = waitUntil(5_000) { SuShell.out("pidof ${prepared.pkg}", 5_000).isEmpty() }
            if (!gone) {
                killByName(prepared.pkg)
                gone = waitUntil(2_000) { SuShell.out("pidof ${prepared.pkg}", 5_000).isEmpty() }
            }
            val digestAfter = digestFiles(prepared.prefsFiles)
            prefsUnchanged = digestBefore.isNotEmpty() && digestAfter == digestBefore
            SuShell.run("rm -f ${q("$TMP_DIR/run.js")}", 5_000)
            var btOk = true
            if (wasOn) {
                setBluetooth(true)
                btOk = waitUntil(12_000) { isBluetoothOn() }
                if (!btOk) log("WARNUNG: Bluetooth ließ sich nicht wieder einschalten - bitte von Hand einschalten.")
            }
            if (prefsUnchanged && btOk && gone) {
                statePrefs.edit().remove(KEY_PENDING).remove(KEY_PENDING_PKG).commit()
            } else if (!prefsUnchanged) {
                log("WARNUNG: CamAPS-FX-Preferences haben sich verändert.")
            }
        }

        failure?.let { throw it }
        if (!prefsUnchanged) {
            throw ExtractionException("Die CamAPS-FX-Daten haben sich während der Extraktion verändert - Schlüssel wird verworfen.")
        }
        return payload ?: throw ExtractionException("Kein Ergebnis.")
    }

    /**
     * A ProBluetooth key store file is named after SHA-256 of the pump's Bluetooth address,
     * which the pump serial determines: YpsoPump_10xxxxxx -> EC:2A:F0:xx:xx:xx.
     */
    private fun serialForPrefs(prefsName: String): String? {
        val stem = prefsName.removeSuffix(".pstore").uppercase(Locale.US)
        if (!Regex("[0-9A-F]{64}").matches(stem)) return null
        val target = ByteArray(32) { i -> stem.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        val md = MessageDigest.getInstance("SHA-256")
        val address = byteArrayOf(0xEC.toByte(), 0x2A, 0xF0.toByte(), 0, 0, 0)
        val digest = ByteArray(32)
        for (serial in 10_000_000..10_999_999) {
            val offset = serial - 10_000_000
            address[3] = (offset ushr 16).toByte()
            address[4] = (offset ushr 8).toByte()
            address[5] = offset.toByte()
            md.update(address)
            md.digest(digest, 0, digest.size)
            if (Arrays.equals(digest, target)) return serial.toString()
        }
        return null
    }

    private fun macForSerial(serial: String): String {
        val offset = serial.toInt() - 10_000_000
        return String.format(Locale.US, "EC:2A:F0:%02X:%02X:%02X", offset ushr 16, (offset ushr 8) and 0xFF, offset and 0xFF)
    }

    private fun camapsInput(prepared: Prepared, data: JSONObject, log: (String) -> Unit): SessionInput {
        val appVersion = sanitizeSourceValue(data.optString("app_version", prepared.version))
        val arr = data.optJSONArray("candidates")
            ?: throw ExtractionException("Extraktor lieferte keine Kandidaten.")
        val candidates = mutableListOf<CamapsCandidate>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val prefs = o.optString("preferences", "").trim()
            val key = o.optString("shared_key", "").trim()
            if (!Regex("[0-9A-Fa-f]{64}").matches(key)) continue
            val createdRaw = o.optString("created_at", "").trim()
            val createdMs = if (Regex("\\d{13}").matches(createdRaw)) createdRaw.toLong() else 0L
            val rebootRaw = o.optString("reboot_counter", "").trim()
            candidates.add(CamapsCandidate(prefs, key, createdRaw, createdMs, rebootRaw, i))
        }
        if (candidates.isEmpty()) {
            throw ExtractionException(
                "Kein gültiger sharedKey in CamAPS FX gefunden - ist die Pumpe in CamAPS FX verbunden " +
                    "und der Key Exchange abgeschlossen?"
            )
        }
        val sorted = candidates.sortedWith(
            compareByDescending<CamapsCandidate> { it.createdMs }.thenByDescending { it.order }
        )
        var chosen: CamapsCandidate? = null
        var serial: String? = null
        for (candidate in sorted) {
            val found = serialForPrefs(candidate.prefs)
            if (found != null) {
                chosen = candidate
                serial = found
                break
            }
        }
        if (chosen == null || serial == null) {
            throw ExtractionException(
                "Die Schlüsseldatei ließ sich keiner YpsoPump-Seriennummer zuordnen - nicht unterstützte CamAPS-FX-Version?"
            )
        }
        if (candidates.size > 1) {
            log("Mehrere Schlüssel gefunden - verwende den neuesten für Pumpe $serial.")
        }
        return SessionInput(
            serial = serial,
            mac = macForSerial(serial),
            keyHex = chosen.key,
            createdRaw = chosen.createdRaw,
            rebootRaw = chosen.rebootRaw,
            appVersion = appVersion
        )
    }

    private fun buildSession(ctx: Context, prepared: Prepared, data: JSONObject, log: (String) -> Unit): ExtractionResult {
        val input = camapsInput(prepared, data, log)
        val keyHex = input.keyHex
        if (!Regex("[0-9a-fA-F]{64}").matches(keyHex)) {
            throw ExtractionException("Ungültiger Schlüssel vom Extraktor (nicht 64 Hex-Zeichen).")
        }
        val keyBytes = keyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        if (keyBytes.all { it == 0.toByte() }) {
            throw ExtractionException("Der gelesene Schlüssel ist null - ungültig.")
        }
        val createdRaw = input.createdRaw
        if (!Regex("\\d{13}").matches(createdRaw)) {
            throw ExtractionException("sharedKeyDate fehlt oder ist ungültig - war CamAPS FX schon mit der Pumpe verbunden?")
        }
        val createdMs = createdRaw.toLong()
        val now = System.currentTimeMillis()
        if (createdMs > now + 5 * 60 * 1000L) {
            throw ExtractionException("sharedKeyDate liegt in der Zukunft.")
        }
        val utc = TimeZone.getTimeZone("UTC")
        val yearFmt = SimpleDateFormat("yyyy", Locale.US).apply { timeZone = utc }
        val createdYear = yearFmt.format(Date(createdMs)).toIntOrNull() ?: 0
        if (createdYear !in 2020..2100) {
            throw ExtractionException("sharedKeyDate liegt außerhalb des gültigen Bereichs.")
        }
        val rebootRaw = input.rebootRaw
        val reboot: Int? = when {
            rebootRaw.isEmpty() || rebootRaw == "null" -> null
            Regex("\\d{1,10}").matches(rebootRaw) -> {
                val v = rebootRaw.toLong()
                if (v in 0..Int.MAX_VALUE) v.toInt() else throw ExtractionException("rebootCounter außerhalb des Bereichs.")
            }
            else -> throw ExtractionException("rebootCounter ungültig.")
        }
        val appVersion = input.appVersion
        val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply { timeZone = utc }
        val createdIso = iso.format(Date(createdMs))
        val capturedIso = iso.format(Date(now))
        val expiresIso = iso.format(Date(createdMs + 28L * 24 * 3600 * 1000))
        val fingerprint = sha256Hex(keyBytes).substring(0, 16)

        val doc = JSONObject().apply {
            put("schema_version", 1)
            put("pump", JSONObject().apply {
                put("mac", input.mac)
                put("serial", input.serial)
            })
            put("shared_key", keyHex.lowercase(Locale.US))
            put("created_at", createdIso)
            put("captured_at", capturedIso)
            put("reboot_counter", reboot ?: JSONObject.NULL)
            put("source", JSONObject().apply {
                put("profile", "probluetooth-pstore-v1")
                put("package", prepared.pkg)
                put("app_version", appVersion)
                put("identity", "bt-name-serial-v1")
            })
        }
        val jsonText = doc.toString(2) + "\n"
        val fileName = "ypso-session-${input.serial}-${SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(now))}.session.json"
        val uri = saveToDownloads(ctx, fileName, jsonText)
        return ExtractionResult(
            serial = input.serial,
            mac = input.mac,
            createdAt = createdIso,
            capturedAt = capturedIso,
            expiresAt = expiresIso,
            fingerprint = fingerprint,
            appVersion = appVersion,
            rebootCounter = reboot,
            fileName = fileName,
            uri = uri,
            jsonText = jsonText
        )
    }

    private fun saveToDownloads(ctx: Context, fileName: String, jsonText: String): Uri {
        val resolver = ctx.contentResolver
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, fileName)
            put(MediaStore.Downloads.MIME_TYPE, "application/json")
            put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/YpsoKeys")
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
            ?: throw ExtractionException("Datei konnte nicht in Downloads/YpsoKeys angelegt werden.")
        try {
            resolver.openOutputStream(uri)?.use { it.write(jsonText.toByteArray(Charsets.UTF_8)) }
                ?: throw ExtractionException("Datei konnte nicht geschrieben werden.")
            val done = ContentValues().apply { put(MediaStore.Downloads.IS_PENDING, 0) }
            resolver.update(uri, done, null, null)
        } catch (e: Exception) {
            try { resolver.delete(uri, null, null) } catch (_: Exception) {}
            if (e is ExtractionException) throw e
            throw ExtractionException("Datei konnte nicht gespeichert werden: ${e.message}")
        }
        return uri
    }
}
