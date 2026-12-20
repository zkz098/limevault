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
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.privatevault.app.security.SensitiveClipboard
import uniffi.vault_mobile_ffi.BruteForcePolicyDto
import java.util.Locale

@Composable
fun SecuritySettingsSheet(
    state: VaultUiState,
    onDismiss: () -> Unit,
    onEnrollBiometric: () -> Unit,
    onDisableBiometric: () -> Unit,
    onAutoLockChange: (Int) -> Unit,
    onVerifyAll: () -> Unit,
    onChangePassword: (String, String) -> Unit,
    onRotateRecovery: (String, (String) -> Unit) -> Unit,
    onSplitShamir: (String, Int, Int, (List<String>) -> Unit) -> Unit,
    onGenerateKeyfile: (String) -> Unit,
    onAttachKeyfile: (String) -> Unit,
    onRevokeSlot: (String) -> Unit,
    onSetDuress: (String, String) -> Unit,
    onClearDuress: () -> Unit,
    onUpdateBruteForce: (BruteForcePolicyDto) -> Unit,
    onClearAuditLogs: () -> Unit,
) {
    val context = LocalContext.current
    var curPw by remember { mutableStateOf("") }
    var newPw by remember { mutableStateOf("") }
    var rotatedKey by remember { mutableStateOf<String?>(null) }
    var shamirShares by remember { mutableStateOf<List<String>>(emptyList()) }
    var keyfileLabel by remember { mutableStateOf("Android Keyfile") }
    var duressRealPw by remember { mutableStateOf("") }
    var duressPw by remember { mutableStateOf("") }
    var clipboardNotice by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("安全中心与存储统计") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                // Storage stats & full-vault integrity verification
                state.summary?.let { s ->
                    Text("存储统计与完整性校验", style = MaterialTheme.typography.titleSmall)
                    Text(
                        text = "文件：${s.fileCount} 个（回收站 ${s.trashedCount}） · 明文总计：${formatBytes(s.totalPlainBytes.toLong())} · 去重密文块：${s.uniqueChunkCount}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    OutlinedButton(
                        onClick = onVerifyAll,
                        enabled = !state.isVerifying,
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(if (state.isVerifying) "正在校验全库密文与哈希..." else "执行全库完整性校验 (verify_all)")
                    }
                    state.verifyReport?.let { rep ->
                        val color = if (rep.failedCount == 0uL) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.error
                        }
                        Text(
                            text = if (rep.failedCount == 0uL) {
                                "校验通过：已验证 ${rep.filesChecked} 个文件 / ${rep.chunksChecked} 个块"
                            } else {
                                "发现 ${rep.failedCount} 个异常文件（共查 ${rep.filesChecked} 个）"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = color,
                        )
                        rep.failureSamples.forEach { sample ->
                            Text(sample, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.error)
                        }
                    }
                    HorizontalDivider()
                }

                // Biometrics enroll / reset / disable
                if (state.canBiometricUnlock) {
                    Text("硬件生物识别解锁", style = MaterialTheme.typography.titleSmall)
                    if (!state.isBiometricEnrolled) {
                        Button(onClick = onEnrollBiometric, modifier = Modifier.fillMaxWidth()) {
                            Text("启用指纹 / 面容快捷解锁")
                        }
                    } else {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedButton(onClick = onEnrollBiometric, modifier = Modifier.weight(1f)) {
                                Text("重新录入")
                            }
                            OutlinedButton(onClick = onDisableBiometric, modifier = Modifier.weight(1f)) {
                                Text("关闭生物识别")
                            }
                        }
                    }
                }

                Text("后台自动锁定延时", style = MaterialTheme.typography.titleSmall)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "关闭", 30 to "30s", 60 to "1m", 300 to "5m").forEach { (secs, label) ->
                        FilterChip(
                            selected = state.autoLockSeconds == secs,
                            onClick = { onAutoLockChange(secs) },
                            label = { Text(label) },
                        )
                    }
                }

                HorizontalDivider()
                Text("修改主密码 & 轮换恢复密钥", style = MaterialTheme.typography.titleSmall)
                OutlinedTextField(
                    value = curPw,
                    onValueChange = { curPw = it },
                    label = { Text("当前主密码") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = newPw,
                    onValueChange = { newPw = it },
                    label = { Text("新主密码") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { onChangePassword(curPw, newPw); curPw = ""; newPw = "" },
                        enabled = curPw.isNotEmpty() && newPw.length >= 8,
                    ) { Text("修改密码") }
                    OutlinedButton(
                        onClick = { onRotateRecovery(curPw) { rotatedKey = it }; curPw = "" },
                        enabled = curPw.isNotEmpty(),
                    ) { Text("轮换恢复密钥") }
                }
                rotatedKey?.let { key ->
                    Text(text = "新恢复密钥：$key", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                SensitiveClipboard.copySensitive(context, "Recovery Key", key)
                                clipboardNotice = "已安全复制恢复密钥（30秒后自动清空）"
                            },
                        ) { Text("安全复制") }
                        OutlinedButton(
                            onClick = { onSplitShamir(key, 2, 3) { shamirShares = it } },
                        ) { Text("生成 2-of-3 分片") }
                    }
                }
                if (shamirShares.isNotEmpty()) {
                    shamirShares.forEachIndexed { idx, sh ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(sh, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                            TextButton(
                                onClick = {
                                    SensitiveClipboard.copySensitive(context, "Shamir Share ${idx + 1}", sh)
                                    clipboardNotice = "已安全复制分片 #${idx + 1}（30秒后自动清空）"
                                },
                            ) { Text("复制") }
                        }
                    }
                }
                clipboardNotice?.let {
                    Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.secondary)
                }

                HorizontalDivider()
                Text("密钥文件槽位 (Header v2)", style = MaterialTheme.typography.titleSmall)
                OutlinedTextField(
                    value = keyfileLabel,
                    onValueChange = { keyfileLabel = it },
                    label = { Text("密钥文件标签") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { onGenerateKeyfile(keyfileLabel) }) { Text("生成并保存") }
                    OutlinedButton(onClick = { onAttachKeyfile(keyfileLabel) }) { Text("绑定已有文件") }
                }
                state.extraSlots.forEach { slot ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("${slot.label} [${slot.kind}]", style = MaterialTheme.typography.bodySmall)
                        TextButton(onClick = { onRevokeSlot(slot.slotIdHex) }) { Text("吊销") }
                    }
                }

                if (!state.isDecoySession) {
                    HorizontalDivider()
                    Text("胁迫密码与独立诱饵空间", style = MaterialTheme.typography.titleSmall)
                    OutlinedTextField(
                        value = duressRealPw,
                        onValueChange = { duressRealPw = it },
                        label = { Text("当前主密码") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = duressPw,
                        onValueChange = { duressPw = it },
                        label = { Text("胁迫诱饵密码") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onSetDuress(duressRealPw, duressPw); duressRealPw = ""; duressPw = "" },
                            enabled = duressRealPw.isNotEmpty() && duressPw.length >= 4,
                        ) { Text(if (state.hasDuressSpace) "更新胁迫密码" else "启用诱饵空间") }
                        if (state.hasDuressSpace) {
                            TextButton(onClick = onClearDuress) { Text("移除诱饵") }
                        }
                    }
                }

                state.bruteForcePolicy?.let { bf ->
                    HorizontalDivider()
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("防暴力破解指数退避锁定", style = MaterialTheme.typography.titleSmall)
                        Switch(
                            checked = bf.enabled,
                            onCheckedChange = { onUpdateBruteForce(bf.copy(enabled = it)) },
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(3u, 5u, 10u).forEach { n ->
                            FilterChip(
                                selected = bf.maxAttempts == n,
                                onClick = { onUpdateBruteForce(bf.copy(maxAttempts = n)) },
                                label = { Text("${n}次") },
                            )
                        }
                    }
                }

                HorizontalDivider()
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("安全审计日志 (${state.auditLogs.size})", style = MaterialTheme.typography.titleSmall)
                    TextButton(onClick = onClearAuditLogs) { Text("清空") }
                }
                state.auditLogs.take(15).forEach { log ->
                    Text(
                        text = "#${log.seq} [${log.event}] ${log.detail}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.height(4.dp))
            }
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text("关闭") } },
    )
}

internal fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KiB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.1f MiB", mb)
    return String.format(Locale.US, "%.2f GiB", mb / 1024.0)
}
