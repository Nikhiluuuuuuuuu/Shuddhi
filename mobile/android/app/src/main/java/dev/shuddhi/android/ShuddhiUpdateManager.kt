package dev.shuddhi.android

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.net.Uri
import android.os.Build
import android.provider.Settings
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.Executors

sealed interface AndroidUpdateState {
    data object Idle : AndroidUpdateState
    data object Checking : AndroidUpdateState
    data class UpToDate(val version: String) : AndroidUpdateState
    data class Downloading(val version: String, val percent: Int) : AndroidUpdateState
    data class Verifying(val version: String) : AndroidUpdateState
    data class Installing(val version: String) : AndroidUpdateState
    data class NeedsInstallPermission(val version: String, val cachedApkPath: String) : AndroidUpdateState
    data class Error(val message: String) : AndroidUpdateState
}

/**
 * Receives Android `PackageInstaller` session events to surface user confirmation sheets
 * cleanly when required or report installation failures.
 */
class UpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, PackageInstaller.STATUS_FAILURE)
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirmIntent: Intent? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_INTENT)
                }
                confirmIntent?.let {
                    it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    context.startActivity(it)
                }
            }
            PackageInstaller.STATUS_SUCCESS -> {
                ShuddhiUpdateManager.notifyInstallCompleted()
            }
            PackageInstaller.STATUS_FAILURE_ABORTED -> {
                ShuddhiUpdateManager.notifyInstallCancelled()
            }
            else -> {
                val msg = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                    ?: "Upgrade installation failed ($status)"
                ShuddhiUpdateManager.notifyInstallError(msg)
            }
        }
    }
}

/**
 * Checks GitHub Releases for newer APKs, verifies SHA-256 against `SHA256SUMS.txt`,
 * caches verified APKs to prevent duplicate re-downloads, and upgrades via `PackageInstaller`.
 */
object ShuddhiUpdateManager {
    private const val GITHUB_LATEST_API =
        "https://api.github.com/repos/Nikhiluuuuuuuuu/shuddhi/releases/latest"
    private const val INSTALL_ACTION = "dev.shuddhi.android.INSTALL_STATUS"
    private val executor = Executors.newSingleThreadExecutor()

    private val _state = MutableStateFlow<AndroidUpdateState>(AndroidUpdateState.Idle)
    val state: StateFlow<AndroidUpdateState> = _state.asStateFlow()

    fun checkAndUpgrade(context: Context) {
        val cur = _state.value
        if (cur is AndroidUpdateState.Checking ||
            cur is AndroidUpdateState.Downloading ||
            cur is AndroidUpdateState.Verifying ||
            cur is AndroidUpdateState.Installing
        ) {
            return
        }

        if (cur is AndroidUpdateState.NeedsInstallPermission) {
            val cached = File(cur.cachedApkPath)
            if (cached.isFile) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                    !context.packageManager.canRequestPackageInstalls()
                ) {
                    openInstallPermissionSettings(context)
                    return
                }
                installCachedApk(context.applicationContext, cur.version, cached)
                return
            }
        }

        _state.value = AndroidUpdateState.Checking
        val appContext = context.applicationContext
        executor.execute {
            runCheckAndUpgrade(appContext)
        }
    }

    fun notifyInstallCompleted() {
        _state.value = AndroidUpdateState.UpToDate(BuildConfig.VERSION_NAME)
    }

    fun notifyInstallCancelled() {
        _state.value = AndroidUpdateState.Idle
    }

    fun notifyInstallError(message: String) {
        _state.value = AndroidUpdateState.Error(message)
    }

    private fun runCheckAndUpgrade(context: Context) {
        try {
            val releaseRaw = httpGetText(GITHUB_LATEST_API)
            val releaseJson = JSONObject(releaseRaw)
            val tagName = releaseJson.getString("tag_name")
            val latestVer = tagName.trim().trimStart('v', 'V')

            if (compareSemver(latestVer, BuildConfig.VERSION_NAME) <= 0) {
                _state.value = AndroidUpdateState.UpToDate(latestVer)
                return
            }

            val assets = releaseJson.getJSONArray("assets")
            var apkName: String? = null
            var apkUrl: String? = null
            var apkSize = 0L
            var sumsUrl: String? = null

            for (i in 0 until assets.length()) {
                val item = assets.getJSONObject(i)
                val name = item.getString("name")
                val url = item.getString("browser_download_url")
                if (name.equals("SHA256SUMS.txt", ignoreCase = true)) {
                    sumsUrl = url
                } else if (name.endsWith("-android-universal.apk", ignoreCase = true) ||
                    (apkName == null && name.endsWith(".apk", ignoreCase = true))
                ) {
                    apkName = name
                    apkUrl = url
                    apkSize = item.optLong("size", 0L)
                }
            }

            val resolvedName = apkName ?: throw IllegalStateException("Release v$latestVer has no APK asset")
            val resolvedUrl = apkUrl ?: throw IllegalStateException("Missing APK URL")
            val resolvedSumsUrl = sumsUrl ?: throw IllegalStateException("Missing SHA256SUMS.txt")

            val sumsMap = parseSha256Sums(httpGetText(resolvedSumsUrl))
            val expectedSha = sumsMap[resolvedName]
                ?: throw IllegalStateException("SHA256SUMS.txt missing digest for $resolvedName")

            val cacheRoot = File(context.cacheDir, "updates")
            val verDir = File(cacheRoot, "v$latestVer")
            verDir.mkdirs()
            pruneOldCacheDirs(cacheRoot, "v$latestVer")

            val targetApk = File(verDir, resolvedName)
            val alreadyVerified = targetApk.isFile &&
                computeFileSha256(targetApk).equals(expectedSha, ignoreCase = true)

            if (!alreadyVerified) {
                val partFile = File(verDir, "$resolvedName.part")
                if (partFile.exists()) partFile.delete()

                downloadFile(resolvedUrl, partFile, apkSize) { pct ->
                    _state.value = AndroidUpdateState.Downloading(latestVer, pct)
                }

                _state.value = AndroidUpdateState.Verifying(latestVer)
                val actualSha = computeFileSha256(partFile)
                if (!actualSha.equals(expectedSha, ignoreCase = true)) {
                    partFile.delete()
                    throw SecurityException("APK SHA-256 verification failed")
                }
                if (targetApk.exists()) targetApk.delete()
                if (!partFile.renameTo(targetApk)) {
                    partFile.copyTo(targetApk, overwrite = true)
                    partFile.delete()
                }
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                !context.packageManager.canRequestPackageInstalls()
            ) {
                _state.value = AndroidUpdateState.NeedsInstallPermission(latestVer, targetApk.absolutePath)
                openInstallPermissionSettings(context)
                return
            }

            installCachedApk(context, latestVer, targetApk)
        } catch (err: Exception) {
            _state.value = AndroidUpdateState.Error(err.message ?: "Update failed")
        }
    }

    private fun installCachedApk(context: Context, version: String, apkFile: File) {
        _state.value = AndroidUpdateState.Installing(version)
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_NOT_REQUIRED)
        }
        val sessionId = installer.createSession(params)
        installer.openSession(sessionId).use { session ->
            session.openWrite("shuddhi-update.apk", 0, apkFile.length()).use { out ->
                FileInputStream(apkFile).use { input ->
                    input.copyTo(out, 65_536)
                }
                session.fsync(out)
            }
            val callbackIntent = Intent(context, UpdateInstallReceiver::class.java).apply {
                action = INSTALL_ACTION
            }
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getBroadcast(context, sessionId, callbackIntent, flags)
            session.commit(pendingIntent.intentSender)
        }
    }

    private fun openInstallPermissionSettings(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val intent = Intent(
                Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                Uri.parse("package:${context.packageName}")
            ).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(intent)
        }
    }

    private fun httpGetText(urlStr: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 20_000
            setRequestProperty("Accept", "application/vnd.github+json")
            setRequestProperty("User-Agent", "shuddhi-android/${BuildConfig.VERSION_NAME}")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("HTTP $code from release server")
            }
            return conn.inputStream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun downloadFile(
        urlStr: String,
        dest: File,
        expectedBytes: Long,
        onProgress: (Int) -> Unit
    ) {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            connectTimeout = 15_000
            readTimeout = 30_000
            instanceFollowRedirects = true
            setRequestProperty("User-Agent", "shuddhi-android/${BuildConfig.VERSION_NAME}")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                throw IllegalStateException("Download returned HTTP $code")
            }
            val total = conn.contentLengthLong.takeIf { it > 0L } ?: expectedBytes
            BufferedInputStream(conn.inputStream).use { input ->
                FileOutputStream(dest).use { output ->
                    val buf = ByteArray(32_768)
                    var received = 0L
                    var lastPct = -1
                    while (true) {
                        val n = input.read(buf)
                        if (n <= 0) break
                        output.write(buf, 0, n)
                        received += n
                        if (total > 0L) {
                            val pct = ((received * 100L) / total).toInt().coerceIn(0, 100)
                            if (pct != lastPct) {
                                lastPct = pct
                                onProgress(pct)
                            }
                        }
                    }
                    output.flush()
                }
            }
        } finally {
            conn.disconnect()
        }
    }

    private fun pruneOldCacheDirs(root: File, keepDirName: String) {
        root.listFiles()?.forEach { child ->
            if (child.isDirectory && child.name != keepDirName) {
                child.deleteRecursively()
            }
        }
    }

    internal fun parseSha256Sums(raw: String): Map<String, String> {
        val map = mutableMapOf<String, String>()
        for (line in raw.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val parts = trimmed.split(Regex("\\s+"), limit = 2)
            if (parts.size != 2) continue
            val hex = parts[0].lowercase()
            if (hex.length != 64 || !hex.all { it in '0'..'9' || it in 'a'..'f' }) continue
            val fileName = parts[1].trim().trimStart('*').substringAfterLast('/')
            if (fileName.isNotEmpty()) {
                map[fileName] = hex
            }
        }
        return map
    }

    internal fun computeFileSha256(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        FileInputStream(file).use { input ->
            val buf = ByteArray(65_536)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    internal fun compareSemver(lhs: String, rhs: String): Int {
        fun parse(v: String): IntArray {
            val clean = v.trim().trimStart('v', 'V').substringBefore('-')
            val segs = clean.split('.')
            return intArrayOf(
                segs.getOrNull(0)?.toIntOrNull() ?: 0,
                segs.getOrNull(1)?.toIntOrNull() ?: 0,
                segs.getOrNull(2)?.toIntOrNull() ?: 0
            )
        }
        val a = parse(lhs)
        val b = parse(rhs)
        for (i in 0..2) {
            if (a[i] != b[i]) return a[i] - b[i]
        }
        return 0
    }
}
