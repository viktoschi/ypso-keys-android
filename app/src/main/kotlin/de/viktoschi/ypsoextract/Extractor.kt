package de.viktoschi.ypsoextract

import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.text.SimpleDateFormat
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
    val mylifeInstalled: Boolean,
    val mylifeVersion: String?,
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

    const val PKG = "net.sinovo.mylife.app"
    const val PREFS_NAME = "net.sinovo.mylife.app.microsoft.maui.essentials.preferences"
    const val PREFS_REL = "shared_prefs/$PREFS_NAME.xml"
    const val DB_REL = "files/mylifeHealthData.db"
    const val DB_QUERY =
        "SELECT d.SerialNumber, m.UUID FROM \"PATIENT.DEVICE\" d JOIN DEVICE_NAME_MAPPING m ON m.DeviceId=d.DeviceId WHERE d.Active=1 AND m.Name LIKE 'YpsoPump_%'"
    const val FRIDA_VERSION = "17.17.0"
    const val STATE_PREFS = "extract_state"
    const val KEY_PENDING = "pending_bt_was_on"
    const val TMP_DIR = "/data/local/tmp/ypso-keys"
    const val TESTED_MYLIFE = "2.6.1.001"

    private const val EOF = "\u0000__EOF__"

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
        var installed = false
        var version: String? = null
        try {
            val info = ctx.packageManager.getPackageInfo(PKG, 0)
            installed = true
            version = info.versionName
        } catch (_: Exception) {
        }
        if (!installed) {
            val r = SuShell.run("pm path --user 0 $PKG", 10_000)
            if (r.output.contains("package:")) {
                installed = true
                version = SuShell.out("dumpsys package $PKG | grep -m1 versionName=")
                    .substringAfter("versionName=").trim().ifEmpty { null }
            }
        }
        return Precheck(abiOk, rootOk, rootDetail, installed, version, abiOk && rootOk && installed)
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

    /** Cleans up after an interrupted run: kills Frida, stops mylife, restores Bluetooth. */
    fun cleanupLeftovers(restoreBluetooth: Boolean, log: (String) -> Unit): Boolean {
        killByName("frida-inject")
        SuShell.run("am force-stop $PKG", 10_000)
        val gone = waitUntil(5_000) { SuShell.out("pidof $PKG", 5_000).isEmpty() }
        SuShell.run("rm -f ${SuShell.quote("$TMP_DIR/run.js")}", 5_000)
        var btOk = true
        if (restoreBluetooth) {
            setBluetooth(true)
            btOk = waitUntil(12_000) { isBluetoothOn() }
            if (!btOk) log("Hinweis: Bluetooth ließ sich nicht wieder einschalten – bitte von Hand einschalten.")
        }
        return gone && btOk
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun sha256OfFileViaRoot(path: String): String? {
        val out = SuShell.run("sha256sum ${SuShell.quote(path)}", 15_000).output
        return Regex("\\b([a-f0-9]{64})\\b").find(out)?.groupValues?.get(1)
    }

    private fun sanitizeSourceValue(value: String): String {
        val cleaned = value.replace(Regex("[^A-Za-z0-9_.:() -]"), "_").take(200)
        return cleaned.ifBlank { "unknown" }
    }

    private fun mapAgentError(raw: String): String {
        val key = raw.trim().lineSequence().firstOrNull()?.take(200) ?: "unbekannt"
        return when {
            key.startsWith("CONTEXT_NOT_READY") -> "mylife App wurde nicht rechtzeitig gestartet (Kontext nicht bereit)."
            key.startsWith("BLUETOOTH_NOT_OFF") -> "Bluetooth war beim Start der Extraktion nicht aus."
            key.startsWith("PREFERENCES_MISSING") -> "mylife-Preferences nicht gefunden."
            key.startsWith("KEYSET_MISSING") -> "Schlüsselbund (keyset) der mylife App fehlt – nicht unterstützte mylife-Version?"
            key.startsWith("MASTER_KEY_MISSING") -> "AndroidKeyStore-Masterkey der mylife App fehlt."
            key.startsWith("AMBIGUOUS_KEY_RECORD") -> "In mylife wurde kein oder mehr als ein sharedKey gefunden – ist die Pumpe in mylife verbunden? (nicht unterstützte mylife-Version?)"
            key.startsWith("AMBIGUOUS_PUMP_RECORD") -> "Keine oder mehrere aktive YpsoPump in der mylife-Datenbank gefunden."
            key.startsWith("PREFERENCE_READ_FAILED_") -> "mylife-Preferences konnten nicht gelesen werden ($key)."
            else -> "Extraktion fehlgeschlagen: $key"
        }
    }

    private fun buildRunJs(agentPatched: String): String {
        val config = JSONObject().apply {
            put("package", PKG)
            put("preferences", PREFS_NAME)
            put("preferences_path", PREFS_REL)
            put("alias", PREFS_NAME)
            put("identity", "mylife-db-v1")
            put("identity_config", JSONObject().apply {
                put("database_path", DB_REL)
                put("query", DB_QUERY)
            })
            put("encoding", "hex")
            put("fields", JSONObject().apply {
                put("shared_key", "sharedKey")
                put("created_at", "sharedKeyDate")
                put("reboot_counter", "rebootCounter")
            })
        }
        val configJson = config.toString()
        return agentPatched + "\n;\n" + """
(function () {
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

        val pmPath = SuShell.run("pm path --user 0 $PKG")
        if (!pmPath.output.contains("package:")) {
            throw ExtractionException("Die mylife App ($PKG) ist auf diesem Telefon nicht installiert.")
        }
        var appVersion = try {
            ctx.packageManager.getPackageInfo(PKG, 0).versionName ?: ""
        } catch (_: Exception) {
            ""
        }
        if (appVersion.isBlank()) {
            appVersion = SuShell.out("dumpsys package $PKG | grep -m1 versionName=")
                .substringAfter("versionName=").trim()
        }
        log("mylife App $appVersion gefunden (getestet: $TESTED_MYLIFE)")

        val dumpsys = SuShell.out("dumpsys package $PKG", 20_000)
        val dataDir = Regex("^\\s*dataDir=(/[A-Za-z0-9_./-]+)\\s*$", RegexOption.MULTILINE)
            .find(dumpsys)?.groupValues?.get(1)
            ?: throw ExtractionException("dataDir der mylife App nicht gefunden.")
        val prefsFile = "$dataDir/$PREFS_REL"
        val dbFile = "$dataDir/$DB_REL"
        if (SuShell.run("test -f ${SuShell.quote(prefsFile)}").code != 0) {
            throw ExtractionException("mylife-Preferences fehlen – die mylife App wurde auf diesem Telefon noch nicht eingerichtet.")
        }
        val digestBefore = sha256OfFileViaRoot(prefsFile)
            ?: throw ExtractionException("mylife-Preferences nicht lesbar.")
        if (SuShell.run("test -f ${SuShell.quote(dbFile)}").code != 0) {
            throw ExtractionException("mylife-Datenbank fehlt – mylife einmal öffnen und mit der Pumpe verbinden.")
        }
        log("mylife-Daten gefunden")

        // Prepare Frida binary and the script for this run.
        val localBin = File(ctx.filesDir, "frida-inject")
        if (!localBin.exists() || localBin.length() == 0L) {
            log("Entpacke frida-inject (einmalig, ca. 53 MB) …")
            ctx.assets.open("frida-inject").use { input ->
                localBin.outputStream().use { output -> input.copyTo(output) }
            }
        }
        val localAgent = File(ctx.filesDir, "agent.js")
        if (!localAgent.exists() || localAgent.length() == 0L) {
            ctx.assets.open("agent.js").use { input ->
                localAgent.outputStream().use { output -> input.copyTo(output) }
            }
        }
        val agent = localAgent.readText(Charsets.UTF_8)
        val readDef = "rpc.exports.read = (config) => new Promise((resolve, reject) => {"
        if (!agent.contains(readDef)) {
            throw ExtractionException("agent.js unerwartet (Marker fehlt).")
        }
        val patched = agent.replace(readDef, "globalThis.__ypsoRead = (config) => new Promise((resolve, reject) => {")
        val localRun = File(ctx.filesDir, "run.js")
        localRun.writeText(buildRunJs(patched), Charsets.UTF_8)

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

        // Lifecycle: stop mylife, remember Bluetooth state for crash recovery.
        val statePrefs = ctx.getSharedPreferences(STATE_PREFS, Context.MODE_PRIVATE)
        SuShell.run("am force-stop $PKG", 10_000)
        if (!waitUntil(5_000) { SuShell.out("pidof $PKG", 5_000).isEmpty() }) {
            throw ExtractionException("mylife App ließ sich nicht beenden.")
        }
        val wasOn = isBluetoothOn()
        statePrefs.edit().putString(KEY_PENDING, if (wasOn) "1" else "0").commit()

        var payload: JSONObject? = null
        var failure: Exception? = null
        var prefsUnchanged = false
        var procRef: Process? = null

        try {
            if (wasOn) {
                log("Schalte Bluetooth aus …")
                setBluetooth(false)
                if (!waitUntil(15_000) { !isBluetoothOn() }) {
                    throw ExtractionException("Bluetooth ließ sich nicht ausschalten.")
                }
            }
            log("Starte mylife unter Frida …")
            val cmd = "TMPDIR=${q(TMP_DIR)} HOME=${q(TMP_DIR)} ${q("$TMP_DIR/frida-inject")} -f $PKG -s ${q("$TMP_DIR/run.js")}"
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
            SuShell.run("am force-stop $PKG", 10_000)
            var gone = waitUntil(5_000) { SuShell.out("pidof $PKG", 5_000).isEmpty() }
            if (!gone) {
                killByName(PKG)
                gone = waitUntil(2_000) { SuShell.out("pidof $PKG", 5_000).isEmpty() }
            }
            val digestAfter = sha256OfFileViaRoot(prefsFile)
            prefsUnchanged = digestAfter != null && digestAfter == digestBefore
            SuShell.run("rm -f ${q("$TMP_DIR/run.js")}", 5_000)
            var btOk = true
            if (wasOn) {
                setBluetooth(true)
                btOk = waitUntil(12_000) { isBluetoothOn() }
                if (!btOk) log("WARNUNG: Bluetooth ließ sich nicht wieder einschalten – bitte von Hand einschalten.")
            }
            if (prefsUnchanged && btOk && gone) {
                statePrefs.edit().remove(KEY_PENDING).commit()
            } else if (!prefsUnchanged) {
                log("WARNUNG: mylife-Preferences haben sich verändert.")
            }
        }

        failure?.let { throw it }
        if (!prefsUnchanged) {
            throw ExtractionException("Die mylife-Daten haben sich während der Extraktion verändert – Schlüssel wird verworfen.")
        }
        val data = payload ?: throw ExtractionException("Kein Ergebnis.")
        log("Schlüssel gelesen; mylife gestoppt, Bluetooth wiederhergestellt")
        return buildSession(ctx, data, appVersion)
    }

    private fun buildSession(ctx: Context, data: JSONObject, fallbackVersion: String): ExtractionResult {
        val keyHex = data.optString("shared_key", "").trim()
        if (!Regex("[0-9a-fA-F]{64}").matches(keyHex)) {
            throw ExtractionException("Ungültiger Schlüssel vom Extraktor (nicht 64 Hex-Zeichen).")
        }
        val keyBytes = keyHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        if (keyBytes.all { it == 0.toByte() }) {
            throw ExtractionException("Der gelesene Schlüssel ist null – ungültig.")
        }
        val createdRaw = data.optString("created_at", "").trim()
        if (!Regex("\\d{13}").matches(createdRaw)) {
            throw ExtractionException("sharedKeyDate fehlt oder ist ungültig – war mylife schon mit der Pumpe verbunden?")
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
        val uuid = data.optString("pump_uuid", "")
        if (!Regex("00000000-0000-0000-0000-[a-fA-F0-9]{12}").matches(uuid)) {
            throw ExtractionException("Pumpen-UUID in mylife ungültig oder nicht gefunden.")
        }
        val tail = uuid.substring(uuid.length - 12)
        val mac = tail.chunked(2).joinToString(":") { it.uppercase(Locale.US) }
        val serial = data.optString("pump_serial", "")
        if ("null" == serial || !Regex("[A-Za-z0-9_-]{1,64}").matches(serial)) {
            throw ExtractionException("Seriennummer der Pumpe ungültig.")
        }
        val appVersion = sanitizeSourceValue(data.optString("app_version", fallbackVersion))
        val rebootRaw = data.optString("reboot_counter", "").trim()
        val reboot: Int? = when {
            rebootRaw.isEmpty() || rebootRaw == "null" -> null
            Regex("\\d{1,10}").matches(rebootRaw) -> {
                val v = rebootRaw.toLong()
                if (v in 0..Int.MAX_VALUE) v.toInt() else throw ExtractionException("rebootCounter außerhalb des Bereichs.")
            }
            else -> throw ExtractionException("rebootCounter ungültig.")
        }
        val iso = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply { timeZone = utc }
        val createdIso = iso.format(Date(createdMs))
        val capturedIso = iso.format(Date(now))
        val expiresIso = iso.format(Date(createdMs + 28L * 24 * 3600 * 1000))
        val fingerprint = sha256Hex(keyBytes).substring(0, 16)

        val doc = JSONObject().apply {
            put("schema_version", 1)
            put("pump", JSONObject().apply {
                put("mac", mac)
                put("serial", serial)
            })
            put("shared_key", keyHex.lowercase(Locale.US))
            put("created_at", createdIso)
            put("captured_at", capturedIso)
            put("reboot_counter", reboot ?: JSONObject.NULL)
            put("source", JSONObject().apply {
                put("profile", "mylife-maui-v1")
                put("package", PKG)
                put("app_version", appVersion)
                put("identity", "mylife-db-v1")
            })
        }
        val jsonText = doc.toString(2) + "\n"
        val fileName = "ypso-session-$serial-${SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date(now))}.session.json"
        val uri = saveToDownloads(ctx, fileName, jsonText)
        return ExtractionResult(
            serial = serial,
            mac = mac,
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
