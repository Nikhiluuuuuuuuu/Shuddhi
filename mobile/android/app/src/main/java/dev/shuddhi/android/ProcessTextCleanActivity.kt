package dev.shuddhi.android

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import uniffi.shuddhi_ffi.FfiCleaningPreset
import uniffi.shuddhi_ffi.cleanTextMobile

/**
 * Android `ACTION_PROCESS_TEXT` context action purifying highlighted text/links in any app
 * automatically and updating the replacement text or clipboard cleanly.
 */
class ProcessTextCleanActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val selected = intent?.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString()
        val readonly = intent?.getBooleanExtra(Intent.EXTRA_PROCESS_TEXT_READONLY, true) ?: true

        if (!selected.isNullOrBlank()) {
            val res = cleanTextMobile(selected, FfiCleaningPreset.BALANCED)
            ShuddhiStatsStore.recordTextResult(this, res)
            if (!readonly) {
                setResult(
                    RESULT_OK,
                    Intent().putExtra(Intent.EXTRA_PROCESS_TEXT, res.cleanedText)
                )
            } else {
                val cb = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                ShuddhiStatsStore.markAutoClipboardCleaned(this, res.cleanedText)
                cb.setPrimaryClip(ClipData.newPlainText("Shuddhi Clean URL", res.cleanedText))
                Toast.makeText(
                    this,
                    if (res.changed) "Cleaned & copied" else "Already clean",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
        finish()
    }
}
