package com.privatevault.app.sync

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ServiceInfo
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.ForegroundInfo
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.privatevault.app.autofill.VaultAutofillSessionStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
        runCatching { setForeground(buildForegroundInfo("正在加密同步保管库...")) }

        return runCatching {
            val report = withContext(Dispatchers.IO) { session.syncNow() }
            postCompletionNotification(
                "后台同步完成：上传 ${report.uploadedChunks} 块，下载 ${report.downloadedChunks} 块",
            )
            Result.success()
        }.getOrElse { err ->
            postCompletionNotification("后台同步失败：${err.message ?: "网络异常"}")
            Result.retry()
        }
    }

    private fun buildForegroundInfo(text: String): ForegroundInfo {
        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_sync)
            .setContentTitle("Private Vault 加密同步")
            .setContentText(text)
            .setOngoing(true)
            .setProgress(0, 0, true)
            .build()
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
            .setContentTitle("Private Vault")
            .setContentText(text)
            .setAutoCancel(true)
            .build()
        runCatching { nm.notify(NOTIFICATION_ID + 1, notification) }
    }

    companion object {
        private const val UNIQUE_WORK_NAME = "private_vault_periodic_sync"
        private const val CHANNEL_ID = "private_vault_sync"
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
