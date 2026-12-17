package dev.shuddhi.android

import android.app.Activity
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import uniffi.shuddhi_ffi.FfiCleaningPreset
import uniffi.shuddhi_ffi.cleanUrlMobile

/**
 * Default HTTP/HTTPS Link Broker activity on Android (like Velja for Android).
 * Intercepts clicked links from chat/email apps, purifies them locally via `shuddhi-ffi`
 * in < 1 ms, and forwards to the user's preferred non-Shuddhi browser with loop protection.
 */
class LinkBrokerActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val incoming = intent?.data?.toString()
        if (incoming.isNullOrBlank()) {
            finish()
            return
        }

        val cleaned = try {
            cleanUrlMobile(incoming, FfiCleaningPreset.BALANCED).cleanedUrl
        } catch (_: Exception) {
            incoming
        }

        val forward = Intent(Intent.ACTION_VIEW, Uri.parse(cleaned)).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        val candidates = packageManager.queryIntentActivities(forward, 0)
            .map { it.activityInfo.packageName }
            .filter { it != packageName && it != "android" }

        if (candidates.isNotEmpty()) {
            forward.`package` = candidates.first()
            startActivity(forward)
        }
        finish()
    }
}
