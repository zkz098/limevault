package com.limevault.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import uniffi.vault_mobile_ffi.P2pPeerInfo
import uniffi.vault_mobile_ffi.RemoteSyncConfig
import uniffi.vault_mobile_ffi.SyncPrefsDto

private enum class RemoteKind(val label: String) {
    WEBDAV("WebDAV"),
    S3("S3 / R2"),
    GDRIVE("Google Drive"),
    ONEDRIVE("OneDrive"),
    DROPBOX("Dropbox"),
    B2("Backblaze B2"),
    OSS("Aliyun OSS"),
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SyncDialog(
    initialConfig: RemoteSyncConfig?,
    initialPrefs: SyncPrefsDto,
    bgSyncIntervalMinutes: Long,
    bgSyncWifiOnly: Boolean,
    bgSyncChargingOnly: Boolean,
    p2pPeers: List<P2pPeerInfo>,
    p2pDiscovering: Boolean,
    syncProgress: SyncUiProgress? = null,
    onDismiss: () -> Unit,
    onSaveAndSync: (RemoteSyncConfig, SyncPrefsDto) -> Unit,
    onQuickSync: () -> Unit,
    onCancelSync: () -> Unit = {},
    onConfigureBackgroundSync: (Long, Boolean, Boolean) -> Unit,
    onDiscoverP2p: () -> Unit,
    onSyncP2pPeer: (String) -> Unit,
) {
    val initKind = when (initialConfig) {
        is RemoteSyncConfig.S3 -> RemoteKind.S3
        is RemoteSyncConfig.GDrive -> RemoteKind.GDRIVE
        is RemoteSyncConfig.OneDrive -> RemoteKind.ONEDRIVE
        is RemoteSyncConfig.Dropbox -> RemoteKind.DROPBOX
        is RemoteSyncConfig.B2 -> RemoteKind.B2
        is RemoteSyncConfig.Oss -> RemoteKind.OSS
        else -> RemoteKind.WEBDAV
    }
    var kind by remember { mutableStateOf(initKind) }

    var endpoint by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.WebDav -> initialConfig.endpoint
                is RemoteSyncConfig.S3 -> initialConfig.endpoint
                is RemoteSyncConfig.Oss -> initialConfig.endpoint
                else -> "https://"
            }
        )
    }
    var username by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.WebDav)?.username ?: "") }
    var password by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.WebDav)?.password ?: "") }
    var region by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.region ?: "auto") }
    var bucket by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.S3 -> initialConfig.bucket
                is RemoteSyncConfig.B2 -> initialConfig.bucket
                is RemoteSyncConfig.Oss -> initialConfig.bucket
                else -> ""
            }
        )
    }
    var bucketId by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.B2)?.bucketId ?: "") }
    var accessKey by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.S3 -> initialConfig.accessKeyId
                is RemoteSyncConfig.B2 -> initialConfig.applicationKeyId
                is RemoteSyncConfig.Oss -> initialConfig.accessKeyId
                else -> ""
            }
        )
    }
    var secretKey by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.S3 -> initialConfig.secretAccessKey
                is RemoteSyncConfig.B2 -> initialConfig.applicationKey
                is RemoteSyncConfig.Oss -> initialConfig.accessKeySecret
                else -> ""
            }
        )
    }
    var accessToken by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.GDrive -> initialConfig.accessToken
                is RemoteSyncConfig.OneDrive -> initialConfig.accessToken
                is RemoteSyncConfig.Dropbox -> initialConfig.accessToken
                else -> ""
            }
        )
    }
    var root by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.WebDav -> initialConfig.root
                is RemoteSyncConfig.S3 -> initialConfig.root
                is RemoteSyncConfig.GDrive -> initialConfig.root
                is RemoteSyncConfig.OneDrive -> initialConfig.root
                is RemoteSyncConfig.Dropbox -> initialConfig.root
                is RemoteSyncConfig.B2 -> initialConfig.root
                is RemoteSyncConfig.Oss -> initialConfig.root
                else -> "/vault"
            }
        )
    }

    var onDemand by remember(initialPrefs) { mutableStateOf(initialPrefs.onDemand) }
    var cacheLimitMb by remember(initialPrefs) { mutableIntStateOf(initialPrefs.localCacheLimitMb.toInt()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("跨设备同步与云盘后端") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    RemoteKind.entries.forEach { k ->
                        FilterChip(
                            selected = kind == k,
                            onClick = { kind = k },
                            label = { Text(k.label) },
                        )
                    }
                }

                OutlinedTextField(
                    value = root,
                    onValueChange = { root = it },
                    label = { Text("远端目录前缀") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                when (kind) {
                    RemoteKind.WEBDAV -> {
                        OutlinedTextField(
                            value = endpoint,
                            onValueChange = { endpoint = it },
                            label = { Text("Endpoint URL") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = username,
                                onValueChange = { username = it },
                                label = { Text("用户名") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = password,
                                onValueChange = { password = it },
                                label = { Text("密码") },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }

                    RemoteKind.GDRIVE, RemoteKind.ONEDRIVE, RemoteKind.DROPBOX -> {
                        OutlinedTextField(
                            value = accessToken,
                            onValueChange = { accessToken = it },
                            label = { Text("${kind.label} OAuth2 Access Token") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    RemoteKind.S3, RemoteKind.B2, RemoteKind.OSS -> {
                        if (kind != RemoteKind.B2) {
                            OutlinedTextField(
                                value = endpoint,
                                onValueChange = { endpoint = it },
                                label = { Text(if (kind == RemoteKind.OSS) "OSS Endpoint" else "Endpoint URL") },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = bucket,
                                onValueChange = { bucket = it },
                                label = { Text("Bucket") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                            if (kind == RemoteKind.S3) {
                                OutlinedTextField(
                                    value = region,
                                    onValueChange = { region = it },
                                    label = { Text("Region") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                            } else if (kind == RemoteKind.B2) {
                                OutlinedTextField(
                                    value = bucketId,
                                    onValueChange = { bucketId = it },
                                    label = { Text("Bucket ID") },
                                    singleLine = true,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                        OutlinedTextField(
                            value = accessKey,
                            onValueChange = { accessKey = it },
                            label = { Text(if (kind == RemoteKind.B2) "Application Key ID" else "Access Key ID") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = secretKey,
                            onValueChange = { secretKey = it },
                            label = { Text(if (kind == RemoteKind.B2) "Application Key" else "Secret Key") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }

                HorizontalDivider()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("稀疏按需同步 (On-Demand)", style = MaterialTheme.typography.titleSmall)
                        Text("仅同步缩略图与元数据，原件查看时按需下载", style = MaterialTheme.typography.bodySmall)
                    }
                    Switch(checked = onDemand, onCheckedChange = { onDemand = it })
                }

                Text("本地冷缓存上限 (MiB)", style = MaterialTheme.typography.labelMedium)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "不限", 256 to "256M", 512 to "512M", 1024 to "1G").forEach { (mb, label) ->
                        FilterChip(
                            selected = cacheLimitMb == mb,
                            onClick = { cacheLimitMb = mb },
                            label = { Text(label) },
                        )
                    }
                }

                HorizontalDivider()
                var bgInterval by remember(bgSyncIntervalMinutes) { mutableStateOf(bgSyncIntervalMinutes) }
                var wifiOnly by remember(bgSyncWifiOnly) { mutableStateOf(bgSyncWifiOnly) }
                var chargingOnly by remember(bgSyncChargingOnly) { mutableStateOf(bgSyncChargingOnly) }
                Text("后台定时同步 (WorkManager)", style = MaterialTheme.typography.titleSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0L to "关闭", 15L to "15m", 60L to "1h", 360L to "6h").forEach { (mins, label) ->
                        FilterChip(
                            selected = bgInterval == mins,
                            onClick = {
                                bgInterval = mins
                                onConfigureBackgroundSync(bgInterval, wifiOnly, chargingOnly)
                            },
                            label = { Text(label) },
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("仅在 Wi-Fi 下后台同步", style = MaterialTheme.typography.bodySmall)
                    Switch(
                        checked = wifiOnly,
                        onCheckedChange = {
                            wifiOnly = it
                            onConfigureBackgroundSync(bgInterval, wifiOnly, chargingOnly)
                        },
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("仅在充电时后台同步", style = MaterialTheme.typography.bodySmall)
                    Switch(
                        checked = chargingOnly,
                        onCheckedChange = {
                            chargingOnly = it
                            onConfigureBackgroundSync(bgInterval, wifiOnly, chargingOnly)
                        },
                    )
                }

                HorizontalDivider()
                Text("局域网 P2P 直连同步 (QUIC + mDNS)", style = MaterialTheme.typography.titleSmall)
                TextButton(
                    onClick = onDiscoverP2p,
                    enabled = !p2pDiscovering,
                ) {
                    Text(if (p2pDiscovering) "正在扫描局域网..." else "扫描局域网同库设备")
                }
                p2pPeers.forEach { peer ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(peer.instanceName, style = MaterialTheme.typography.bodyMedium)
                            Text("${peer.addr} · ${peer.deviceIdHex.take(12)}", style = MaterialTheme.typography.bodySmall)
                        }
                        TextButton(onClick = { onSyncP2pPeer(peer.addr) }) {
                            Text("直连同步")
                        }
                    }
                }

                if (initialConfig != null) {
                    Spacer(Modifier.height(4.dp))
                    TextButton(
                        onClick = onQuickSync,
                        enabled = syncProgress == null,
                    ) { Text("使用已保存配置立即同步") }
                }

                if (syncProgress != null) {
                    HorizontalDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = syncProgress.titleText,
                            style = MaterialTheme.typography.titleSmall,
                            modifier = Modifier.weight(1f),
                        )
                        if (!syncProgress.isIndeterminate) {
                            Text(
                                text = "${syncProgress.percent}%",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        TextButton(
                            onClick = onCancelSync,
                            enabled = !syncProgress.cancelling,
                        ) {
                            Text(if (syncProgress.cancelling) "取消中..." else "停止")
                        }
                    }
                    if (syncProgress.isIndeterminate) {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    } else {
                        LinearProgressIndicator(
                            progress = { syncProgress.fraction },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        },
        confirmButton = {
            TextButton(
                enabled = syncProgress == null,
                onClick = {
                    val cfg = when (kind) {
                        RemoteKind.WEBDAV -> RemoteSyncConfig.WebDav(
                            endpoint.trim(),
                            username,
                            password,
                            root.trim(),
                        )
                        RemoteKind.S3 -> RemoteSyncConfig.S3(
                            endpoint.trim(),
                            region.trim(),
                            bucket.trim(),
                            accessKey.trim(),
                            secretKey.trim(),
                            root.trim(),
                        )
                        RemoteKind.GDRIVE -> RemoteSyncConfig.GDrive(accessToken.trim(), root.trim())
                        RemoteKind.ONEDRIVE -> RemoteSyncConfig.OneDrive(accessToken.trim(), root.trim())
                        RemoteKind.DROPBOX -> RemoteSyncConfig.Dropbox(accessToken.trim(), root.trim())
                        RemoteKind.B2 -> RemoteSyncConfig.B2(
                            accessKey.trim(),
                            secretKey.trim(),
                            bucket.trim(),
                            bucketId.trim(),
                            root.trim(),
                        )
                        RemoteKind.OSS -> RemoteSyncConfig.Oss(
                            endpoint.trim(),
                            bucket.trim(),
                            accessKey.trim(),
                            secretKey.trim(),
                            root.trim(),
                        )
                    }
                    val prefs = SyncPrefsDto(
                        onDemand = onDemand,
                        autoSyncIntervalSecs = initialPrefs.autoSyncIntervalSecs,
                        localCacheLimitMb = cacheLimitMb.toUInt(),
                    )
                    onSaveAndSync(cfg, prefs)
                },
            ) { Text("保存并同步") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}
