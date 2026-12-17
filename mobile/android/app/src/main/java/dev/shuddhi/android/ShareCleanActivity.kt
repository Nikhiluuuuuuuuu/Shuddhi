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
 * Android Share Sheet target (`ACTION_SEND`) cleaning tracking links automatically
 * and placing the clean URL/message directly onto Android's system clipboard.
 */
class ShareCleanActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sharedText = intent?.getStringExtra(Intent.EXTRA_TEXT)
        if (!sharedText.isNullOrBlank()) {
            val result = cleanTextMobile(sharedText, FfiCleaningPreset.BALANCED)
            ShuddhiStatsStore.markAutoClipboardCleaned(this, result.cleanedText)
            ShuddhiStatsStore.recordTextResult(this, result)
            val clipboard = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            clipboard.setPrimaryClip(ClipData.newPlainText("Shuddhi Clean URL", result.cleanedText))
            Toast.makeText(
                this,
                if (result.changed) "Cleaned ${result.totalParamsRemoved} tracker(s)" else "Already clean",
                Toast.LENGTH_SHORT
            ).show()
        }
        finish()
    }
}
