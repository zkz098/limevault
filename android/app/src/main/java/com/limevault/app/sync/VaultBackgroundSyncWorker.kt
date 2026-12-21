package com.limevault.app.sync

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.limevault.app.autofill.VaultAutofillSessionStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.vault_mobile_ffi.SyncPhaseDto
import uniffi.vault_mobile_ffi.SyncProgressDto
import uniffi.vault_mobile_ffi.SyncProgressListener
import java.util.concurrent.TimeUnit

/**
 * WorkManager background sync worker with optional Wi-Fi / charging constraints
 * and an Android foreground progress notification.
 */
class VaultBackgroundSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val session = VaultAutofillSessionStore.getSession()
            ?: return Result.success()

        ensureChannel(applicationContext)
        runCatching { setForeground(buildForegroundInfo("正在加密同步保管库...", 0, true)) }

        val nm = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
        var lastNotifyMs = 0L
        var lastPhase: SyncPhaseDto? = null
        val listener = object : SyncProgressListener {
            override fun onProgress(progress: SyncProgressDto) {
                val now = SystemClock.elapsedRealtime()
                val phaseChanged = progress.phase != lastPhase
                if (!phaseChanged && progress.phase != SyncPhaseDto.DONE && now - lastNotifyMs < 500L) {
                    return
                }
                lastNotifyMs = now
                lastPhase = progress.phase

                val done = progress.done.toLong()
                val total = progress.total.toLong()
                val indeterminate = total <= 0L && progress.phase != SyncPhaseDto.DONE
                val pct = (progress.ratio.coerceIn(0f, 1f) * 100f).toInt().coerceIn(0, 100)
                val text = when (progress.phase) {
                    SyncPhaseDto.PREPARING -> "正在准备加密同步..."
                    SyncPhaseDto.UPLOADING -> "正在上传加密块 ($done/$total)"
                    SyncPhaseDto.PULLING_LOGS -> "正在拉取远端日志 ($done/$total)"
                    SyncPhaseDto.DOWNLOADING -> "正在下载加密块 ($done/$total)"
                    SyncPhaseDto.APPLYING -> "正在应用元数据变更..."
                    SyncPhaseDto.DONE -> "同步完成"
                }
                runCatching {
                    nm?.notify(NOTIFICATION_ID, buildProgressNotification(text, pct, indeterminate))
                }
            }
        }

        return runCatching {
            val report = withContext(Dispatchers.IO) { session.syncNowWithProgress(listener) }
            postCompletionNotification(
                "后台同步完成：上传 ${report.uploadedChunks} 块，下载 ${report.downloadedChunks} 块",
            )
            Result.success()
        }.getOrElse { err ->
            postCompletionNotification("后台同步失败：${err.message ?: "网络异常"}")
            Result.retry()
        }
    }

    private fun buildProgressNotification(text: String, progress: Int, indeterminate: Boolean) =
        NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("LimeVault 加密同步")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(100, progress, indeterminate)
            .build()

    private fun buildForegroundInfo(text: String, progress: Int, indeterminate: Boolean): ForegroundInfo {
        val notification = buildProgressNotification(text, progress, indeterminate)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ForegroundInfo(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC,
            )
        } else {
            ForegroundInfo(NOTIFICATION_ID, notification)
        }
    }

    private fun postCompletionNotification(text: String) {
        val nm = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
            ?: return
        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .setContentTitle("LimeVault")
            .setContentText(text)
            .setAutoCancel(true)
            .build()
        runCatching { nm.notify(NOTIFICATION_ID + 1, notification) }
    }

    companion object {
        private const val UNIQUE_WORK_NAME = "limevault_periodic_sync"
        private const val CHANNEL_ID = "limevault_sync"
        private const val NOTIFICATION_ID = 4102

        fun ensureChannel(context: Context) {
            val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager
                ?: return
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                val ch = NotificationChannel(
                    CHANNEL_ID,
                    "加密云同步进度",
                    NotificationManager.IMPORTANCE_LOW,
                )
                nm.createNotificationChannel(ch)
            }
        }

        fun schedulePeriodicSync(
            context: Context,
            intervalMinutes: Long,
            wifiOnly: Boolean,
            chargingOnly: Boolean,
        ) {
            val wm = WorkManager.getInstance(context)
            if (intervalMinutes <= 0L) {
                wm.cancelUniqueWork(UNIQUE_WORK_NAME)
                return
            }
            val safeInterval = intervalMinutes.coerceAtLeast(15L)
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(if (wifiOnly) NetworkType.UNMETERED else NetworkType.CONNECTED)
                .setRequiresCharging(chargingOnly)
                .build()
            val request = PeriodicWorkRequestBuilder<VaultBackgroundSyncWorker>(
                safeInterval,
                TimeUnit.MINUTES,
            )
                .setConstraints(constraints)
                .build()
            wm.enqueueUniquePeriodicWork(
                UNIQUE_WORK_NAME,
                ExistingPeriodicWorkPolicy.UPDATE,
                request,
            )
        }
    }
}
