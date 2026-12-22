package com.limevault.app.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.limevault.app.R
import uniffi.vault_mobile_ffi.RemoteSyncConfig

private enum class LockTab { PASSWORD, RECOVERY, KEYFILE, CLONE }

@Composable
fun LockScreen(
    state: VaultUiState,
    onCreateVault: (String) -> Unit,
    onUnlockPassword: (String) -> Unit,
    onUnlockRecovery: (String) -> Unit,
    onPickKeyfileUnlock: () -> Unit,
    onUnlockBiometric: () -> Unit,
    onCloneRemote: (String, RemoteSyncConfig) -> Unit,
) {
    var activeTab by remember { mutableStateOf(LockTab.PASSWORD) }
    var password by remember { mutableStateOf("") }
    var confirmPassword by remember { mutableStateOf("") }
    var recoveryKey by remember { mutableStateOf("") }

    var endpoint by remember { mutableStateOf("https://") }
    var username by remember { mutableStateOf("") }
    var remotePassword by remember { mutableStateOf("") }
    var remoteRoot by remember { mutableStateOf("/vault") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Image(
            painter = painterResource(R.drawable.ic_limevault_logo),
            contentDescription = "LimeVault",
            modifier = Modifier.size(64.dp),
        )
        Spacer(Modifier.height(12.dp))
        Text("LimeVault", style = MaterialTheme.typography.headlineMedium)
        Text(
            text = if (state.hasExistingVault) "输入主密码、密钥文件或恢复密钥解锁" else "创建本地加密保管库或从远端克隆",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (state.pendingShareCount > 0) {
            Spacer(Modifier.height(8.dp))
            Text(
                text = "已收到 ${state.pendingShareCount} 个分享文件，解锁后将自动加密入库",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        state.lockoutStatus?.let { st ->
            if (st.lockedRemainingSecs > 0uL || st.failedAttempts > 0u) {
                Spacer(Modifier.height(10.dp))
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = if (st.lockedRemainingSecs > 0uL) {
                            "防暴力破解锁定中：请等待 ${st.lockedRemainingSecs} 秒（已失败 ${st.failedAttempts} 次）"
                        } else {
                            "警告：已记录 ${st.failedAttempts} 次解锁失败"
                        },
                        color = MaterialTheme.colorScheme.onErrorContainer,
                        style = MaterialTheme.typography.bodySmall,
                        modifier = Modifier.padding(12.dp),
                    )
                }
            }
        }

        Spacer(Modifier.height(20.dp))

        if (state.hasExistingVault) {
            val tabCount = if (state.hasKeyfileSlots) 3 else 2
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = activeTab == LockTab.PASSWORD,
                    onClick = { activeTab = LockTab.PASSWORD },
                    shape = SegmentedButtonDefaults.itemShape(0, tabCount),
                ) { Text("主密码") }
                SegmentedButton(
                    selected = activeTab == LockTab.RECOVERY,
                    onClick = { activeTab = LockTab.RECOVERY },
                    shape = SegmentedButtonDefaults.itemShape(1, tabCount),
                ) { Text("恢复密钥") }
                if (state.hasKeyfileSlots) {
                    SegmentedButton(
                        selected = activeTab == LockTab.KEYFILE,
                        onClick = { activeTab = LockTab.KEYFILE },
                        shape = SegmentedButtonDefaults.itemShape(2, tabCount),
                    ) { Text("密钥文件") }
                }
            }
        } else {
            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = activeTab != LockTab.CLONE,
                    onClick = { activeTab = LockTab.PASSWORD },
                    shape = SegmentedButtonDefaults.itemShape(0, 2),
                ) { Text("新建保管库") }
                SegmentedButton(
                    selected = activeTab == LockTab.CLONE,
                    onClick = { activeTab = LockTab.CLONE },
                    shape = SegmentedButtonDefaults.itemShape(1, 2),
                ) { Text("远端克隆") }
            }
        }

        Spacer(Modifier.height(20.dp))

        when {
            !state.hasExistingVault && activeTab == LockTab.CLONE -> {
                var cloneBackend by remember { mutableStateOf("webdav") }
                var s3Region by remember { mutableStateOf("auto") }
                var s3Bucket by remember { mutableStateOf("") }
                var accessKey by remember { mutableStateOf("") }
                var secretKey by remember { mutableStateOf("") }

                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    listOf("webdav" to "WebDAV", "s3" to "S3 / R2", "oss" to "阿里云 OSS").forEachIndexed { idx, (id, label) ->
                        SegmentedButton(
                            selected = cloneBackend == id,
                            onClick = { cloneBackend = id },
                            shape = SegmentedButtonDefaults.itemShape(idx, 3),
                        ) { Text(label) }
                    }
                }
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = endpoint,
                    onValueChange = { endpoint = it },
                    label = {
                        Text(
                            when (cloneBackend) {
                                "s3" -> "S3 / R2 Endpoint URL"
                                "oss" -> "OSS Endpoint (如 https://oss-cn-hangzhou.aliyuncs.com)"
                                else -> "WebDAV 服务器地址"
                            }
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                if (cloneBackend == "s3" || cloneBackend == "oss") {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = s3Bucket,
                            onValueChange = { s3Bucket = it },
                            label = { Text("Bucket") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        if (cloneBackend == "s3") {
                            OutlinedTextField(
                                value = s3Region,
                                onValueChange = { s3Region = it },
                                label = { Text("Region") },
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = accessKey,
                            onValueChange = { accessKey = it },
                            label = { Text("Access Key ID") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = secretKey,
                            onValueChange = { secretKey = it },
                            label = { Text("Secret Key") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                } else {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedTextField(
                            value = username,
                            onValueChange = { username = it },
                            label = { Text("用户名") },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedTextField(
                            value = remotePassword,
                            onValueChange = { remotePassword = it },
                            label = { Text("服务密码") },
                            visualTransformation = PasswordVisualTransformation(),
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Spacer(Modifier.height(8.dp))
                }
                OutlinedTextField(
                    value = remoteRoot,
                    onValueChange = { remoteRoot = it },
                    label = { Text("远端目录 / 前缀") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(8.dp))
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("保管库主密码") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = {
                        val cfg = when (cloneBackend) {
                            "s3" -> RemoteSyncConfig.S3(
                                endpoint.trim(),
                                s3Region.trim(),
                                s3Bucket.trim(),
                                accessKey.trim(),
                                secretKey.trim(),
                                remoteRoot.trim(),
                            )
                            "oss" -> RemoteSyncConfig.Oss(
                                endpoint.trim(),
                                s3Bucket.trim(),
                                accessKey.trim(),
                                secretKey.trim(),
                                remoteRoot.trim(),
                            )
                            else -> RemoteSyncConfig.WebDav(
                                endpoint.trim(),
                                username,
                                remotePassword,
                                remoteRoot.trim(),
                            )
                        }
                        onCloneRemote(password, cfg)
                    },
                    enabled = !state.isBusy && password.isNotEmpty() && endpoint.isNotBlank() &&
                        (cloneBackend == "webdav" || s3Bucket.isNotBlank()),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.CloudDownload, contentDescription = null)
                    Spacer(Modifier.size(8.dp))
                    Text("从远端克隆并解锁")
                }
            }

            state.hasExistingVault && activeTab == LockTab.RECOVERY -> {
                OutlinedTextField(
                    value = recoveryKey,
                    onValueChange = { recoveryKey = it },
                    label = { Text("恢复密钥或 M 个 Shamir 分片 (PVS1-...)") },
                    modifier = Modifier.fillMaxWidth(),
                    minLines = 3,
                )
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = { onUnlockRecovery(recoveryKey) },
                    enabled = !state.isBusy && recoveryKey.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("使用恢复密钥 / 分片解锁") }
            }

            state.hasExistingVault && activeTab == LockTab.KEYFILE -> {
                Button(
                    onClick = onPickKeyfileUnlock,
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Icon(Icons.Default.Key, contentDescription = null)
                    Spacer(Modifier.size(8.dp))
                    Text("选择已注册的密钥文件并解锁")
                }
            }

            else -> {
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text("主密码") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (!state.hasExistingVault) {
                    Spacer(Modifier.height(8.dp))
                    OutlinedTextField(
                        value = confirmPassword,
                        onValueChange = { confirmPassword = it },
                        label = { Text("确认主密码") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                Spacer(Modifier.height(16.dp))
                Button(
                    onClick = {
                        if (state.hasExistingVault) onUnlockPassword(password)
                        else if (password == confirmPassword && password.isNotEmpty()) onCreateVault(password)
                    },
                    enabled = !state.isBusy && password.isNotEmpty() &&
                        (state.hasExistingVault || password == confirmPassword),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(if (state.hasExistingVault) "解锁" else "创建保管库")
                }

                if (state.hasExistingVault && state.canBiometricUnlock && state.isBiometricEnrolled) {
                    Spacer(Modifier.height(12.dp))
                    OutlinedButton(
                        onClick = onUnlockBiometric,
                        enabled = !state.isBusy,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Default.Fingerprint, contentDescription = null)
                        Spacer(Modifier.size(8.dp))
                        Text("指纹 / 面容解锁")
                    }
                }
            }
        }

        if (state.isBusy) {
            Spacer(Modifier.height(16.dp))
            CircularProgressIndicator()
        }
        state.errorMessage?.let { err ->
            Spacer(Modifier.height(12.dp))
            Text(text = err, color = MaterialTheme.colorScheme.error)
        }
        if (!state.hasExistingVault && password.isNotEmpty() && confirmPassword.isNotEmpty() && password != confirmPassword) {
            Spacer(Modifier.height(8.dp))
            TextButton(onClick = {}) {
                Text("两次输入的主密码不一致", color = MaterialTheme.colorScheme.error)
            }
        }
    }
}
