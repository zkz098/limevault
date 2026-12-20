package com.privatevault.app.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * Copies sensitive secrets (recovery keys, Shamir shares, notes, passwords) to the Android
 * clipboard with `EXTRA_IS_SENSITIVE = true` (hiding system clipboard previews on Android 13+)
 * and automatically clears the clipboard after a short TTL.
 */
object SensitiveClipboard {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var pendingClear: Runnable? = null

    fun copySensitive(
        context: Context,
        label: String,
        secret: String,
        clearAfterMs: Long = 30_000L,
    ) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = ClipData.newPlainText(label, secret)
        clip.description.extras = PersistableBundle().apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            } else {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        cm.setPrimaryClip(clip)

        pendingClear?.let { mainHandler.removeCallbacks(it) }
        val clearTask = Runnable {
            runCatching {
                val current = cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()
                if (current == secret) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip()
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                }
            }
        }
        pendingClear = clearTask
        mainHandler.postDelayed(clearTask, clearAfterMs)
    }
}
