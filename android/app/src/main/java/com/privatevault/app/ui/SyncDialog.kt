package com.privatevault.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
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
import uniffi.vault_mobile_ffi.RemoteSyncConfig
import uniffi.vault_mobile_ffi.SyncPrefsDto

private enum class RemoteKind { WEBDAV, S3 }

@Composable
fun SyncDialog(
    initialConfig: RemoteSyncConfig?,
    initialPrefs: SyncPrefsDto,
    onDismiss: () -> Unit,
    onSaveAndSync: (RemoteSyncConfig, SyncPrefsDto) -> Unit,
    onQuickSync: () -> Unit,
) {
    val initKind = if (initialConfig is RemoteSyncConfig.S3) RemoteKind.S3 else RemoteKind.WEBDAV
    var kind by remember { mutableStateOf(initKind) }

    var endpoint by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.WebDav -> initialConfig.endpoint
                is RemoteSyncConfig.S3 -> initialConfig.endpoint
                else -> "https://"
            }
        )
    }
    var username by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.WebDav)?.username ?: "") }
    var password by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.WebDav)?.password ?: "") }
    var region by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.region ?: "auto") }
    var bucket by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.bucket ?: "") }
    var accessKey by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.accessKeyId ?: "") }
    var secretKey by remember { mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.secretAccessKey ?: "") }
    var root by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.WebDav -> initialConfig.root
                is RemoteSyncConfig.S3 -> initialConfig.root
                else -> "/vault"
            }
        )
    }

    var onDemand by remember(initialPrefs) { mutableStateOf(initialPrefs.onDemand) }
    var cacheLimitMb by remember(initialPrefs) { mutableIntStateOf(initialPrefs.localCacheLimitMb.toInt()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("跨设备同步与稀疏模式") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    SegmentedButton(
                        selected = kind == RemoteKind.WEBDAV,
                        onClick = { kind = RemoteKind.WEBDAV },
                        shape = SegmentedButtonDefaults.itemShape(0, 2),
                    ) { Text("WebDAV") }
                    SegmentedButton(
                        selected = kind == RemoteKind.S3,
                        onClick = { kind = RemoteKind.S3 },
                        shape = SegmentedButtonDefaults.itemShape(1, 2),
                    ) { Text("S3 / R2 / OSS") }
                }

                OutlinedTextField(
                    value = endpoint,
                    onValueChange = { endpoint = it },
                    label = { Text("Endpoint URL") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = root,
                    onValueChange = { root = it },
                    label = { Text("远端路径") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                if (kind == RemoteKind.WEBDAV) {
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
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = bucket,
                            onValueChange = { bucket = it },
                            label = { Text("Bucket") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = region,
                            onValueChange = { region = it },
                            label = { Text("Region") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    OutlinedTextField(
                        value = accessKey,
                        onValueChange = { accessKey = it },
                        label = { Text("Access Key ID") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = secretKey,
                        onValueChange = { secretKey = it },
                        label = { Text("Secret Access Key") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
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

                if (initialConfig != null) {
                    Spacer(Modifier.height(4.dp))
                    TextButton(onClick = onQuickSync) { Text("使用已保存配置立即同步") }
                }
            }
        },
        confirmButton = {
            TextButton(
                onClick = {
                    val cfg = if (kind == RemoteKind.WEBDAV) {
                        RemoteSyncConfig.WebDav(endpoint, username, password, root)
                    } else {
                        RemoteSyncConfig.S3(endpoint, region, bucket, accessKey, secretKey, root)
                    }
                    val prefs = SyncPrefsDto(
                        onDemand = onDemand,
                        autoSyncintervalOrZero(initialPrefs),
                        cacheLimitMb.toUInt(),
                    )
                    onSaveAndSync(cfg, prefs)
                },
            ) { Text("保存并同步") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

private fun autoSyncintervalOrZero(prefs: SyncPrefsDto): UInt = prefs.autoSyncIntervalSecs
