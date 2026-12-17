package dev.shuddhi.android

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.os.Bundle
import android.provider.Settings
import android.util.TypedValue
import android.view.Gravity
import android.view.ViewGroup
import android.widget.ArrayAdapter
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import uniffi.shuddhi_ffi.FfiCleaningPreset
import uniffi.shuddhi_ffi.cleanUrlMobile
import uniffi.shuddhi_ffi.shuddhiFfiVersion

/**
 * Minimal pure-black Android companion UI allowing live URL purification, clipboard cleaning,
 * preset switching, and 1-tap Default Link Broker activation via Android Default Apps settings.
 */
class MainActivity : Activity() {
    private lateinit var urlInput: EditText
    private lateinit var outputView: TextView
    private lateinit var metaView: TextView
    private lateinit var presetSpinner: Spinner

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        window.statusBarColor = Color.BLACK
        window.navigationBarColor = Color.BLACK

        val dp = { v: Int ->
            TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP,
                v.toFloat(),
                resources.displayMetrics
            ).toInt()
        }

        val root = ScrollView(this).apply {
            setBackgroundColor(Color.BLACK)
        }

        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(24), dp(20), dp(24))
        }

        val title = TextView(this).apply {
            text = "Shuddhi v${shuddhiFfiVersion()}"
            setTextColor(Color.WHITE)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 24f)
            typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        }

        val subtitle = TextView(this).apply {
            text = "Zero-unsafe offline URL purifier, Share Sheet target & Link Broker"
            setTextColor(Color.parseColor("#8A8F98"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(0, dp(4), 0, dp(18))
        }

        val presets = arrayOf("Balanced", "Conservative", "Strict", "Share-Ready")
        presetSpinner = Spinner(this).apply {
            adapter = ArrayAdapter(
                this@MainActivity,
                android.R.layout.simple_spinner_dropdown_item,
                presets
            )
            setBackgroundColor(Color.parseColor("#111317"))
        }

        urlInput = EditText(this).apply {
            setText("https://youtu.be/dQw4w9WgXcQ?si=LeakTok&t=42&utm_source=share")
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#6E7681"))
            hint = "Paste any tracking or redirect link"
            setBackgroundColor(Color.parseColor("#111317"))
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        }

        val btnRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setPadding(0, dp(12), 0, dp(12))
        }

        val cleanBtn = Button(this).apply {
            text = "Clean & Copy"
            setTextColor(Color.BLACK)
            setBackgroundColor(Color.parseColor("#2EA043"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(8)
            }
            setOnClickListener { runClean(copyResult = true) }
        }

        val pasteBtn = Button(this).apply {
            text = "Paste Clipboard"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#1B1F26"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener { pasteFromClipboard() }
        }

        btnRow.addView(cleanBtn)
        btnRow.addView(pasteBtn)

        outputView = TextView(this).apply {
            setTextColor(Color.parseColor("#7EE787"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            typeface = Typeface.MONOSPACE
            setBackgroundColor(Color.parseColor("#0D1117"))
            setPadding(dp(14), dp(12), dp(14), dp(12))
            setTextIsSelectable(true)
        }

        metaView = TextView(this).apply {
            setTextColor(Color.parseColor("#8B949E"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(8), 0, dp(20))
        }

        val brokerBtn = Button(this).apply {
            text = "Enable Default HTTP/HTTPS Link Broker"
            setTextColor(Color.WHITE)
            setBackgroundColor(Color.parseColor("#161B22"))
            gravity = Gravity.CENTER
            setOnClickListener {
                startActivity(Intent(Settings.ACTION_MANAGE_DEFAULT_APPS_SETTINGS))
            }
        }

        val tips = TextView(this).apply {
            text = "• Share any link to Shuddhi from YouTube, Instagram, X, Spotify, or WhatsApp to copy a clean URL.\n• Add the Shuddhi Clean Quick Settings tile for one-tap clipboard sanitization.\n• Set Shuddhi as your default browser app to purify links before opening Chrome/Firefox."
            setTextColor(Color.parseColor("#8B949E"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setPadding(0, dp(16), 0, 0)
        }

        col.addView(title)
        col.addView(subtitle)
        col.addView(presetSpinner)
        col.addView(urlInput, LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = dp(10) })
        col.addView(btnRow)
        col.addView(outputView)
        col.addView(metaView)
        col.addView(brokerBtn)
        col.addView(tips)

        root.addView(col)
        setContentView(root)
        runClean(copyResult = false)
    }

    private fun selectedPreset(): FfiCleaningPreset = when (presetSpinner.selectedItemPosition) {
        1 -> FfiCleaningPreset.CONSERVATIVE
        2 -> FfiCleaningPreset.STRICT
        3 -> FfiCleaningPreset.SHARE_READY
        else -> FfiCleaningPreset.BALANCED
    }

    private fun pasteFromClipboard() {
        val cb = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val txt = cb.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim()
        if (!txt.isNullOrEmpty()) {
            urlInput.setText(txt)
            runClean(copyResult = false)
        } else {
            Toast.makeText(this, "Clipboard empty", Toast.LENGTH_SHORT).show()
        }
    }

    private fun runClean(copyResult: Boolean) {
        val raw = urlInput.text?.toString()?.trim().orEmpty()
        if (raw.isEmpty()) return
        try {
            val res = cleanUrlMobile(raw, selectedPreset())
            outputView.text = res.cleanedUrl
            val strippedKeys = res.removedParams.joinToString(", ") {
                if (it.isIdentityLeak) "${it.key} (ID-leak)" else it.key
            }
            metaView.text = buildString {
                append(if (res.changed) "Removed ${res.removedParams.size} param(s)" else "Already clean")
                if (res.unwrappedHops.isNotEmpty()) append(" · Unwrapped ${res.unwrappedHops.size} hop(s)")
                append(" · ${res.elapsedMicros} µs")
                if (strippedKeys.isNotEmpty()) append("\nStripped: $strippedKeys")
                if (res.securityWarnings.isNotEmpty()) append("\nWarning: ${res.securityWarnings.joinToString("; ")}")
            }
            if (copyResult) {
                val cb = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cb.setPrimaryClip(ClipData.newPlainText("Shuddhi Clean URL", res.cleanedUrl))
                Toast.makeText(this, "Cleaned & copied", Toast.LENGTH_SHORT).show()
            }
        } catch (err: Exception) {
            outputView.text = raw
            metaView.text = err.message ?: "Invalid URL"
        }
    }
}
