package de.viktoschi.ypsoextract

import android.app.Activity
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.ScrollView
import android.widget.TextView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class MainActivity : Activity() {

    private val ui = Handler(Looper.getMainLooper())
    private val executor = Executors.newSingleThreadExecutor()

    private lateinit var statusView: TextView
    private lateinit var stateView: TextView
    private lateinit var extractButton: Button
    private lateinit var camapsButton: Button
    private lateinit var progress: ProgressBar
    private lateinit var logView: TextView
    private lateinit var resultCard: LinearLayout
    private lateinit var resultText: TextView
    private lateinit var resultHint: TextView
    private lateinit var shareButton: Button

    private var busy = false
    private var lastResult: ExtractionResult? = null
    private var lastPrecheck: Precheck? = null

    private val blue = Color.parseColor("#1F6FEB")
    private val dark = Color.parseColor("#14213D")
    private val muted = Color.parseColor("#5B6475")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        buildUi()
        startup()
    }

    override fun onDestroy() {
        super.onDestroy()
        executor.shutdownNow()
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density + 0.5f).toInt()

    private fun card(color: String = "#FFFFFF"): GradientDrawable = GradientDrawable().apply {
        setColor(Color.parseColor(color))
        cornerRadius = dp(14).toFloat()
        setStroke(dp(1), Color.parseColor("#DDE3EA"))
    }

    private fun buildUi() {
        val scroll = ScrollView(this).apply {
            isFillViewport = true
            clipToPadding = false
            setBackgroundColor(Color.parseColor("#F4F6F9"))
        }
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(18), dp(18), dp(18), dp(28))
        }
        scroll.addView(root)

        val title = TextView(this).apply {
            text = "Ypso Key Extractor"
            textSize = 25f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(dark)
        }
        root.addView(title)

        val intro = TextView(this).apply {
            text = "Liest den YpsoPump-Session-Schlüssel aus der mylife App oder CamAPS FX auf diesem gerooteten " +
                "Telefon und speichert ihn als Session-Datei für AAPS+. Die Extraktion arbeitet offline " +
                "(keine Internet-Berechtigung); der Key Exchange in der Quell-App davor braucht Internet."
            textSize = 14f
            setTextColor(muted)
            setPadding(0, dp(6), 0, dp(12))
        }
        root.addView(intro)

        val warning = TextView(this).apply {
            text = "Nur auf dem Quell-Telefon mit gültiger Verbindung zu deiner Pumpe verwenden. " +
                "Während der Extraktion wird Bluetooth kurz ausgeschaltet. " +
                "Getestet: mylife ${KeyExtractor.TESTED_MYLIFE}; CamAPS FX ${KeyExtractor.TESTED_CAMAPS} (Gerätetest ausstehend). " +
                "Android 15, Frida ${KeyExtractor.FRIDA_VERSION}. " +
                "Die Session-Datei enthält den Schlüssel im Klartext - nicht weitergeben und nach dem Import löschen."
            textSize = 13f
            setTextColor(Color.parseColor("#7A4B00"))
            background = card("#FFF6E5")
            setPadding(dp(12), dp(10), dp(12), dp(10))
        }
        root.addView(warning)

        statusView = TextView(this).apply {
            textSize = 14f
            setTextColor(dark)
            setPadding(dp(14), dp(14), dp(14), dp(14))
        }
        val statusCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = card()
            addView(TextView(this@MainActivity).apply {
                text = "Status"
                textSize = 13f
                setTypeface(typeface, Typeface.BOLD)
                setTextColor(muted)
            })
            addView(statusView)
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dp(14)
            layoutParams = lp
        }
        root.addView(statusCard)

        extractButton = Button(this).apply {
            text = "Schlüssel aus mylife auslesen"
            textSize = 16f
            isAllCaps = false
            backgroundTintList = ColorStateList.valueOf(blue)
            setTextColor(Color.WHITE)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            setOnClickListener { startExtraction(Source.MYLIFE) }
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dp(14)
            layoutParams = lp
        }
        root.addView(extractButton)

        camapsButton = Button(this).apply {
            text = "Schlüssel aus CamAPS FX auslesen"
            textSize = 16f
            isAllCaps = false
            backgroundTintList = ColorStateList.valueOf(blue)
            setTextColor(Color.WHITE)
            setPadding(dp(16), dp(14), dp(16), dp(14))
            setOnClickListener { startExtraction(Source.CAMAPS) }
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dp(8)
            layoutParams = lp
        }
        root.addView(camapsButton)

        progress = ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
            visibility = View.GONE
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(6))
            lp.topMargin = dp(10)
            layoutParams = lp
        }
        root.addView(progress)

        stateView = TextView(this).apply {
            text = ""
            textSize = 13f
            setTextColor(muted)
            setPadding(0, dp(8), 0, 0)
        }
        root.addView(stateView)

        logView = TextView(this).apply {
            text = ""
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#2B3445"))
            setPadding(dp(12), dp(12), dp(12), dp(12))
        }
        val logCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = card("#F8FAFC")
            addView(logView)
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dp(14)
            layoutParams = lp
        }
        root.addView(logCard)

        resultCard = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            background = card("#EAF7EE")
            setPadding(dp(14), dp(14), dp(14), dp(14))
            visibility = View.GONE
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dp(14)
            layoutParams = lp
        }
        val resultTitle = TextView(this).apply {
            text = "Session-Datei erstellt"
            textSize = 16f
            setTypeface(typeface, Typeface.BOLD)
            setTextColor(Color.parseColor("#14532D"))
        }
        resultCard.addView(resultTitle)
        resultText = TextView(this).apply {
            textSize = 14f
            setTextColor(dark)
            setPadding(0, dp(8), 0, dp(8))
            typeface = Typeface.MONOSPACE
        }
        resultCard.addView(resultText)
        resultHint = TextView(this).apply {
            text = "Import in AAPS+: YpsoPump-Seite öffnen → Import key → Open session file → " +
                "Downloads/YpsoKeys/<Datei>. Danach die Datei löschen (sie enthält den Schlüssel im Klartext)."
            textSize = 13f
            setTextColor(Color.parseColor("#14532D"))
        }
        resultCard.addView(resultHint)
        shareButton = Button(this).apply {
            text = "Datei teilen"
            textSize = 15f
            isAllCaps = false
            backgroundTintList = ColorStateList.valueOf(blue)
            setTextColor(Color.WHITE)
            setOnClickListener { shareResult() }
            val lp = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT)
            lp.topMargin = dp(10)
            layoutParams = lp
        }
        resultCard.addView(shareButton)
        root.addView(resultCard)

        setContentView(scroll)
        scroll.setOnApplyWindowInsetsListener { v, insets ->
            if (Build.VERSION.SDK_INT >= 30) {
                val bars = insets.getInsets(WindowInsets.Type.systemBars())
                v.setPadding(0, bars.top, 0, bars.bottom)
            } else {
                @Suppress("DEPRECATION")
                v.setPadding(0, insets.systemWindowInsetTop, 0, insets.systemWindowInsetBottom)
            }
            insets
        }
    }

    private fun startup() {
        setBusy(true, "Prüfe Umgebung …")
        executor.execute {
            val prefs = getSharedPreferences(KeyExtractor.STATE_PREFS, MODE_PRIVATE)
            val pending = prefs.getString(KeyExtractor.KEY_PENDING, null)
            if (pending != null) {
                val pkg = prefs.getString(KeyExtractor.KEY_PENDING_PKG, null) ?: KeyExtractor.PKG
                appendLog("Unterbrochene Extraktion gefunden – räume auf …")
                val ok = KeyExtractor.cleanupLeftovers(pkg, pending == "1") { msg -> appendLog(msg) }
                if (ok) {
                    prefs.edit().remove(KeyExtractor.KEY_PENDING).remove(KeyExtractor.KEY_PENDING_PKG).commit()
                    appendLog("Aufgeräumt: Quell-App gestoppt, Bluetooth wiederhergestellt.")
                } else {
                    appendLog("Aufräumen unvollständig – bitte Bluetooth prüfen.")
                }
            }
            val pc = KeyExtractor.precheck(this)
            ui.post {
                if (isFinishing || isDestroyed) return@post
                showPrecheck(pc)
                setBusy(false, if (pc.ready) "Bereit." else "Voraussetzungen nicht erfüllt – siehe Status.")
            }
        }
    }

    private fun showPrecheck(pc: Precheck) {
        val sb = StringBuilder()
        sb.append("Gerät: ")
        sb.append(if (pc.abiOk) "arm64-v8a ok" else "NICHT arm64-v8a – nicht unterstützt")
        sb.append('\n')
        sb.append("Root (su): ")
        sb.append(if (pc.rootOk) "ok" else "FEHLT – ${pc.rootDetail}")
        sb.append('\n')
        sb.append("mylife App: ")
        if (pc.mylifeInstalled) {
            sb.append("Version ${pc.mylifeVersion ?: "unbekannt"}")
            if (pc.mylifeVersion != null && pc.mylifeVersion != KeyExtractor.TESTED_MYLIFE) {
                sb.append(" (getestet: ${KeyExtractor.TESTED_MYLIFE} - andere Version ungetestet)")
            }
        } else {
            sb.append("NICHT installiert")
        }
        sb.append("\nCamAPS FX: ")
        if (pc.camapsInstalled) {
            sb.append("Version ${pc.camapsVersion ?: "unbekannt"}")
            if (pc.camapsPackage != null) sb.append(" (${pc.camapsPackage})")
        } else {
            sb.append("NICHT installiert")
        }
        statusView.text = sb.toString()
        lastPrecheck = pc
        extractButton.isEnabled = pc.mylifeInstalled
        camapsButton.isEnabled = pc.camapsInstalled
    }

    private fun setBusy(value: Boolean, state: String? = null) {
        busy = value
        if (value) {
            extractButton.isEnabled = false
            camapsButton.isEnabled = false
        } else {
            val pc = lastPrecheck
            extractButton.isEnabled = pc?.mylifeInstalled == true
            camapsButton.isEnabled = pc?.camapsInstalled == true
        }
        progress.visibility = if (value) View.VISIBLE else View.GONE
        if (state != null) stateView.text = state
    }

    private fun appendLog(message: String) {
        val stamp = SimpleDateFormat("HH:mm:ss", Locale.GERMANY).format(Date())
        val line = "$stamp  $message"
        ui.post {
            if (!isDestroyed) {
                logView.append("$line\n")
            }
        }
    }

    private fun startExtraction(source: Source) {
        if (busy) return
        resultCard.visibility = View.GONE
        lastResult = null
        logView.text = ""
        setBusy(true, "Extrahiere (${source.label}) …")
        appendLog("Start (${source.label}).")
        executor.execute {
            try {
                val res = KeyExtractor.extract(this, source) { msg -> appendLog(msg) }
                ui.post {
                    if (isFinishing || isDestroyed) return@post
                    lastResult = res
                    showResult(res)
                    appendLog("Fertig.")
                    setBusy(false, "Fertig – Datei gespeichert.")
                }
            } catch (e: Exception) {
                val msg = e.message ?: e.javaClass.simpleName
                appendLog("FEHLER: $msg")
                ui.post {
                    if (isFinishing || isDestroyed) return@post
                    setBusy(false, "Fehlgeschlagen.")
                }
            }
        }
    }

    private fun showResult(r: ExtractionResult) {
        resultText.text = buildString {
            appendLine("Pumpe: YpsoPump_${r.serial}")
            appendLine("Bluetooth: ${r.mac}")
            appendLine("Schlüssel erstellt: ${r.createdAt}")
            appendLine("28-Tage-Hinweis bis: ${r.expiresAt}")
            appendLine("Fingerabdruck: ${r.fingerprint}")
            appendLine("Datei: Downloads/YpsoKeys/${r.fileName}")
            append("rebootCounter: ${r.rebootCounter ?: "–"}  ·  ${r.source.label} ${r.appVersion}")
        }
        resultHint.text = "Import in AAPS+: YpsoPump-Seite öffnen → Import key → Open session file → " +
            "Downloads/YpsoKeys/${r.fileName}. Danach die Datei löschen (sie enthält den Schlüssel im Klartext)."
        resultCard.visibility = View.VISIBLE
    }

    private fun shareResult() {
        val r = lastResult ?: return
        val intent = Intent(Intent.ACTION_SEND).apply {
            type = "application/json"
            putExtra(Intent.EXTRA_STREAM, r.uri)
            putExtra(Intent.EXTRA_SUBJECT, r.fileName)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        try {
            startActivity(Intent.createChooser(intent, "Session-Datei teilen"))
        } catch (e: Exception) {
            appendLog("Teilen nicht möglich: ${e.message}")
        }
    }
}
