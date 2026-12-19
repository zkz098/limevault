package com.privatevault.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import uniffi.vault_mobile_ffi.RemoteSyncConfig

private enum class RemoteKind { WEBDAV, S3 }

@Composable
fun SyncDialog(
    initialConfig: RemoteSyncConfig?,
    onDismiss: () -> Unit,
    onSaveAndSync: (RemoteSyncConfig) -> Unit,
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
    var username by remember {
        mutableStateOf((initialConfig as? RemoteSyncConfig.WebDav)?.username ?: "")
    }
    var password by remember {
        mutableStateOf((initialConfig as? RemoteSyncConfig.WebDav)?.password ?: "")
    }
    var region by remember {
        mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.region ?: "auto")
    }
    var bucket by remember {
        mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.bucket ?: "")
    }
    var accessKey by remember {
        mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.accessKeyId ?: "")
    }
    var secretKey by remember {
        mutableStateOf((initialConfig as? RemoteSyncConfig.S3)?.secretAccessKey ?: "")
    }
    var root by remember {
        mutableStateOf(
            when (initialConfig) {
                is RemoteSyncConfig.WebDav -> initialConfig.root
                is RemoteSyncConfig.S3 -> initialConfig.root
                else -> "/vault"
            }
        )
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("跨设备同步（WebDAV / S3）") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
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

                if (initialConfig != null) {
                    Spacer(Modifier.height(4.dp))
                    TextButton(onClick = onQuickSync) {
                        Text("使用已保存配置立即同步")
                    }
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
                    onSaveAndSync(cfg)
                },
            ) { Text("保存并同步") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        },
    )
}
