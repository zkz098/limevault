package com.limevault.app.ui

import android.app.Application
import android.content.Context
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.net.wifi.WifiManager
import android.os.SystemClock
import android.provider.OpenableColumns
import android.util.Log
import androidx.documentfile.provider.DocumentFile
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import coil3.ImageLoader
import com.limevault.app.autofill.VaultAutofillSessionStore
import com.limevault.app.media.ThumbHashCache
import com.limevault.app.media.createZeroDiskImageLoader
import com.limevault.app.security.BiometricKeystore
import com.limevault.app.sync.VaultBackgroundSyncWorker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.vault_mobile_ffi.AlbumItem
import uniffi.vault_mobile_ffi.AuditLogItem
import uniffi.vault_mobile_ffi.BruteForcePolicyDto
import uniffi.vault_mobile_ffi.FileItem
import uniffi.vault_mobile_ffi.GalleryFilter
import uniffi.vault_mobile_ffi.KeySlotInfo
import uniffi.vault_mobile_ffi.LockoutStatusDto
import uniffi.vault_mobile_ffi.MediaImportMeta
import uniffi.vault_mobile_ffi.P2pPeerInfo
import uniffi.vault_mobile_ffi.RemoteSyncConfig
import uniffi.vault_mobile_ffi.SyncPhaseDto
import uniffi.vault_mobile_ffi.SyncPrefsDto
import uniffi.vault_mobile_ffi.SyncProgressDto
import uniffi.vault_mobile_ffi.SyncProgressListener
import uniffi.vault_mobile_ffi.TagSummaryItem
import uniffi.vault_mobile_ffi.VaultSession
import uniffi.vault_mobile_ffi.VaultSummary
import uniffi.vault_mobile_ffi.VerifyReportDto
import uniffi.vault_mobile_ffi.cloneVaultFromRemote
import uniffi.vault_mobile_ffi.combineShamirShares
import uniffi.vault_mobile_ffi.createVault
import uniffi.vault_mobile_ffi.generateKeyfileBytes
import uniffi.vault_mobile_ffi.openVault
import uniffi.vault_mobile_ffi.openVaultWithKeyfileBytes
import uniffi.vault_mobile_ffi.openVaultWithRecovery
import uniffi.vault_mobile_ffi.openVaultWithVmk
import uniffi.vault_mobile_ffi.peekHasKeyfileSlots
import uniffi.vault_mobile_ffi.peekLockoutStatus
import uniffi.vault_mobile_ffi.splitRecoveryKeyShares
import uniffi.vault_mobile_ffi.vaultExists
import java.io.ByteArrayOutputStream
import java.io.File

data class BatchImportProgress(
    val completedFiles: Int,
    val totalFiles: Int,
    val currentFileName: String,
    val bytesProcessed: Long = 0L,
    val totalBytes: Long = 0L,
) {
    val fraction: Float
        get() = when {
            totalFiles <= 0 -> 0f
            completedFiles >= totalFiles -> 1f
            totalBytes > 0L -> (bytesProcessed.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
            else -> (completedFiles.toFloat() / totalFiles.toFloat()).coerceIn(0f, 1f)
        }

    val percent: Int
        get() = (fraction * 100f).toInt().coerceIn(0, 100)
}

data class SyncUiProgress(
    val phase: SyncPhaseDto,
    val done: Long,
    val total: Long,
    val bytesTransferred: Long,
    val ratio: Float,
    val profileName: String? = null,
    val cancelling: Boolean = false,
) {
    val isIndeterminate: Boolean
        get() = total <= 0L && phase != SyncPhaseDto.DONE

    val fraction: Float
        get() = ratio.coerceIn(0f, 1f)

    val percent: Int
        get() = (fraction * 100f).toInt().coerceIn(0, 100)

    val titleText: String
        get() {
            if (cancelling) return "正在取消同步..."
            val prefix = profileName?.takeIf { it.isNotBlank() }?.let { "[$it] " } ?: ""
            val body = when (phase) {
                SyncPhaseDto.PREPARING -> "正在准备加密同步..."
                SyncPhaseDto.UPLOADING -> "正在上传加密块 ($done/$total)"
                SyncPhaseDto.PULLING_LOGS -> "正在拉取远端日志 ($done/$total)"
                SyncPhaseDto.DOWNLOADING -> "正在下载加密块 ($done/$total)"
                SyncPhaseDto.APPLYING -> "正在应用元数据变更..."
                SyncPhaseDto.DONE -> "同步完成"
            }
            return "$prefix$body"
        }

    val bytesText: String
        get() = if (bytesTransferred > 0L) formatSyncBytes(bytesTransferred) else ""
}

private fun formatSyncBytes(bytes: Long): String = when {
    bytes >= 1024L * 1024L * 1024L -> "%.2f GB".format(bytes / (1024.0 * 1024.0 * 1024.0))
    bytes >= 1024L * 1024L -> "%.1f MB".format(bytes / (1024.0 * 1024.0))
    bytes >= 1024L -> "%.1f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}

data class VaultUiState(
    val hasExistingVault: Boolean = false,
    val hasKeyfileSlots: Boolean = false,
    val lockoutStatus: LockoutStatusDto? = null,
    val isUnlocked: Boolean = false,
    val isDecoySession: Boolean = false,
    val hasDuressSpace: Boolean = false,
    val isBusy: Boolean = false,
    val importProgress: BatchImportProgress? = null,
    val syncProgress: SyncUiProgress? = null,
    val statusMessage: String? = null,
    val errorMessage: String? = null,
    val newRecoveryKey: String? = null,
    val canBiometricUnlock: Boolean = false,
    val isBiometricEnrolled: Boolean = false,
    val summary: VaultSummary? = null,
    val filter: GalleryFilter = GalleryFilter.ALL,
    val selectedAlbumId: String? = null,
    val selectedTags: Set<String> = emptySet(),
    val searchQuery: String = "",
    val files: List<FileItem> = emptyList(),
    val albums: List<AlbumItem> = emptyList(),
    val tags: List<TagSummaryItem> = emptyList(),
    val selectedFile: FileItem? = null,
    val showSyncDialog: Boolean = false,
    val showSecuritySheet: Boolean = false,
    val savedRemoteConfig: RemoteSyncConfig? = null,
    val syncPrefs: SyncPrefsDto = SyncPrefsDto(false, 0u, 0u),
    val bgSyncIntervalMinutes: Long = 0L,
    val bgSyncWifiOnly: Boolean = true,
    val bgSyncChargingOnly: Boolean = false,
    val p2pPeers: List<P2pPeerInfo> = emptyList(),
    val p2pDiscovering: Boolean = false,
    val extraSlots: List<KeySlotInfo> = emptyList(),
    val auditLogs: List<AuditLogItem> = emptyList(),
    val bruteForcePolicy: BruteForcePolicyDto? = null,
    val verifyReport: VerifyReportDto? = null,
    val isVerifying: Boolean = false,
    val autoLockSeconds: Int = 60,
    val pendingShareCount: Int = 0,
    val pendingSourceDeleteUris: List<Uri> = emptyList(),
)

class VaultViewModel(application: Application) : AndroidViewModel(application) {

    private val vaultDir: String = File(application.filesDir, "limevault").absolutePath
    private val prefs = application.getSharedPreferences("pv_device_prefs", Context.MODE_PRIVATE)
    val biometricKeystore = BiometricKeystore(application)

    private var session: VaultSession? = null
    private var importJob: Job? = null
    private val pendingSharedUris = mutableListOf<Uri>()

    val imageLoader: ImageLoader = createZeroDiskImageLoader(application) { session }

    private val _uiState = MutableStateFlow(
        VaultUiState(
            hasExistingVault = vaultExists(vaultDir),
            hasKeyfileSlots = peekHasKeyfileSlots(vaultDir),
            lockoutStatus = peekLockoutStatus(vaultDir),
            canBiometricUnlock = biometricKeystore.canUseBiometrics(),
            isBiometricEnrolled = biometricKeystore.isEnrolled(),
            autoLockSeconds = prefs.getInt("auto_lock_secs", 60),
            bgSyncIntervalMinutes = prefs.getLong("bg_sync_interval_min", 0L),
            bgSyncWifiOnly = prefs.getBoolean("bg_sync_wifi_only", true),
            bgSyncChargingOnly = prefs.getBoolean("bg_sync_charging_only", false),
        )
    )
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    fun currentSession(): VaultSession? = session

    fun clearBanner() {
        _uiState.update { it.copy(errorMessage = null, statusMessage = null) }
    }

    fun dismissRecoveryKey() {
        _uiState.update { it.copy(newRecoveryKey = null) }
    }

    fun refreshPreUnlockStatus() {
        _uiState.update {
            it.copy(
                hasExistingVault = vaultExists(vaultDir),
                hasKeyfileSlots = peekHasKeyfileSlots(vaultDir),
                lockoutStatus = peekLockoutStatus(vaultDir),
            )
        }
    }

    fun setAutoLockSeconds(seconds: Int) {
        prefs.edit().putInt("auto_lock_secs", seconds).apply()
        _uiState.update { it.copy(autoLockSeconds = seconds, statusMessage = "自动锁定设置已更新") }
    }

    fun createNewVault(password: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { createVault(vaultDir, password) }
            }.onSuccess { created ->
                session = created.session
                VaultAutofillSessionStore.setSession(created.session)
                biometricKeystore.clear()
                _uiState.update {
                    it.copy(
                        hasExistingVault = true,
                        isUnlocked = true,
                        isBusy = false,
                        newRecoveryKey = created.recoveryKey,
                        isBiometricEnrolled = false,
                        statusMessage = "保管库已创建，请妥善保存恢复密钥",
                    )
                }
                refreshLibrary()
                flushPendingSharedUris()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "创建失败") }
            }
        }
    }

    fun unlockWithPassword(password: String) {
        if (_uiState.value.isBusy) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { openVault(vaultDir, password) }
            }.onSuccess { unlocked ->
                onSessionUnlocked(unlocked)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        lockoutStatus = peekLockoutStatus(vaultDir),
                        errorMessage = err.message ?: "密码错误",
                    )
                }
            }
        }
    }

    fun unlockWithRecoveryKey(rawInput: String) {
        if (_uiState.value.isBusy) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    val trimmed = rawInput.trim()
                    val key = if (trimmed.uppercase().contains("PVS1-")) {
                        val tokens = trimmed.split(Regex("[\\s,;]+")).filter { it.isNotBlank() && !it.startsWith("#") }
                        combineShamirShares(tokens)
                    } else {
                        trimmed
                    }
                    openVaultWithRecovery(vaultDir, key)
                }
            }.onSuccess { unlocked ->
                onSessionUnlocked(unlocked)
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "恢复密钥无效") }
            }
        }
    }

    fun unlockWithKeyfileUri(uri: Uri) {
        if (_uiState.value.isBusy) return
        val resolver = getApplication<Application>().contentResolver
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    val bytes = resolver.openInputStream(uri)?.use {
                        readBytesCapped(it, MAX_KEYFILE_BYTES)
                    } ?: throw IllegalStateException("无法读取密钥文件")
                    try {
                        openVaultWithKeyfileBytes(vaultDir, bytes)
                    } finally {
                        bytes.fill(0)
                    }
                }
            }.onSuccess { unlocked ->
                onSessionUnlocked(unlocked)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        lockoutStatus = peekLockoutStatus(vaultDir),
                        errorMessage = err.message ?: "密钥文件解锁失败",
                    )
                }
            }
        }
    }

    fun unlockWithBiometrics(activity: FragmentActivity) {
        if (_uiState.value.isBusy) return
        biometricKeystore.unlockVmk(
            activity = activity,
            onSuccess = { vmk ->
                viewModelScope.launch {
                    _uiState.update { it.copy(isBusy = true, errorMessage = null) }
                    runCatching {
                        withContext(Dispatchers.IO) {
                            try {
                                openVaultWithVmk(vaultDir, vmk)
                            } finally {
                                vmk.fill(0)
                            }
                        }
                    }.onSuccess { unlocked ->
                        onSessionUnlocked(unlocked)
                    }.onFailure { err ->
                        _uiState.update {
                            it.copy(isBusy = false, errorMessage = err.message ?: "生物识别解锁失败")
                        }
                    }
                }
            },
            onError = { msg -> _uiState.update { it.copy(errorMessage = msg) } },
        )
    }

    fun enrollBiometrics(activity: FragmentActivity) {
        val active = session ?: return
        val vmk = active.exportVmkBytes()
        if (vmk.isEmpty()) return
        biometricKeystore.enrollVmk(
            activity = activity,
            vmkBytes = vmk,
            onSuccess = {
                vmk.fill(0)
                _uiState.update { it.copy(isBiometricEnrolled = true, statusMessage = "已启用硬件生物识别解锁") }
            },
            onError = { msg ->
                vmk.fill(0)
                _uiState.update { it.copy(errorMessage = msg) }
            },
        )
    }

    fun disableBiometrics() {
        biometricKeystore.clear()
        _uiState.update { it.copy(isBiometricEnrolled = false, statusMessage = "已关闭并清除生物识别密钥") }
    }

    fun verifyAllIntegrity() {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isVerifying = true, errorMessage = null) }
            runCatching { withContext(Dispatchers.IO) { active.verifyAllIntegrity() } }
                .onSuccess { rep ->
                    val msg = if (rep.failedCount == 0uL) {
                        "全库完整性校验通过：${rep.filesChecked} 个文件 / ${rep.chunksChecked} 个密文块"
                    } else {
                        "完整性校验发现 ${rep.failedCount} 个异常文件"
                    }
                    _uiState.update { it.copy(isVerifying = false, verifyReport = rep, statusMessage = msg) }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isVerifying = false, errorMessage = err.message ?: "完整性校验失败") }
                }
        }
    }

    fun cloneFromRemote(password: String, config: RemoteSyncConfig) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { cloneVaultFromRemote(vaultDir, password, config) }
            }.onSuccess { cloned ->
                onSessionUnlocked(cloned)
                _uiState.update { it.copy(statusMessage = "已从远端克隆保管库") }
            }.onFailure { err ->
                Log.e("LimeVaultSync", "cloneFromRemote failed", err)
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "克隆失败") }
            }
        }
    }

    fun lockVault() {
        importJob?.cancel()
        importJob = null
        session?.cancelSync()
        val old = session
        session = null
        VaultAutofillSessionStore.clear()
        old?.invalidate()
        old?.close()
        imageLoader.memoryCache?.clear()
        ThumbHashCache.clear()
        _uiState.update {
            VaultUiState(
                hasExistingVault = vaultExists(vaultDir),
                hasKeyfileSlots = peekHasKeyfileSlots(vaultDir),
                lockoutStatus = peekLockoutStatus(vaultDir),
                canBiometricUnlock = biometricKeystore.canUseBiometrics(),
                isBiometricEnrolled = biometricKeystore.isEnrolled(),
                autoLockSeconds = prefs.getInt("auto_lock_secs", 60),
                bgSyncIntervalMinutes = prefs.getLong("bg_sync_interval_min", 0L),
                bgSyncWifiOnly = prefs.getBoolean("bg_sync_wifi_only", true),
                bgSyncChargingOnly = prefs.getBoolean("bg_sync_charging_only", false),
            )
        }
    }

    private fun onSessionUnlocked(unlocked: VaultSession) {
        val prev = session
        session = unlocked
        prev?.invalidate()
        prev?.close()
        VaultAutofillSessionStore.setSession(unlocked)
        _uiState.update {
            it.copy(
                hasExistingVault = true,
                isUnlocked = true,
                isDecoySession = unlocked.isDecoy(),
                hasDuressSpace = unlocked.hasDuressSpace(),
                isBusy = false,
                errorMessage = null,
            )
        }
        refreshLibrary()
        flushPendingSharedUris()
    }

    fun enqueueSharedUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        if (session != null && _uiState.value.isUnlocked) {
            importUris(uris)
        } else {
            pendingSharedUris.addAll(uris)
            _uiState.update { it.copy(pendingShareCount = pendingSharedUris.size) }
        }
    }

    private fun flushPendingSharedUris() {
        if (pendingSharedUris.isEmpty()) return
        val queued = pendingSharedUris.toList()
        pendingSharedUris.clear()
        _uiState.update { it.copy(pendingShareCount = 0) }
        importUris(queued)
    }

    fun setFilter(filter: GalleryFilter) {
        _uiState.update { it.copy(filter = filter, selectedAlbumId = null, selectedTags = emptySet()) }
        refreshLibrary()
    }

    fun selectAlbum(albumId: String?) {
        _uiState.update { it.copy(selectedAlbumId = albumId, selectedTags = emptySet(), filter = GalleryFilter.ALL) }
        refreshLibrary()
    }

    fun toggleTag(tagNorm: String) {
        _uiState.update { cur ->
            val next = if (tagNorm in cur.selectedTags) cur.selectedTags - tagNorm else cur.selectedTags + tagNorm
            cur.copy(selectedTags = next, selectedAlbumId = null, filter = GalleryFilter.ALL)
        }
        refreshLibrary()
    }

    fun setSearchQuery(query: String) {
        _uiState.update { it.copy(searchQuery = query) }
        refreshLibrary()
    }

    fun openFile(item: FileItem?) {
        _uiState.update { it.copy(selectedFile = item) }
    }

    fun openSyncDialog(show: Boolean) {
        _uiState.update { it.copy(showSyncDialog = show) }
    }

    fun openSecuritySheet(show: Boolean) {
        _uiState.update { it.copy(showSecuritySheet = show) }
        if (show) refreshSecurityState()
    }

    fun refreshLibrary() {
        val active = session ?: return
        val state = _uiState.value
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val summary = active.summary()
                    val files = if (state.selectedTags.isNotEmpty()) {
                        active.listFilesForTags(state.selectedTags.toList())
                    } else {
                        active.listFiles(
                            filter = state.filter,
                            albumId = state.selectedAlbumId,
                            searchQuery = state.searchQuery.ifBlank { null },
                        )
                    }
                    val albums = active.listAlbums()
                    val tags = active.listTags()
                    val remote = active.getRemoteConfig()
                    val syncPrefs = active.getSyncPreferences()
                    LibrarySnapshot(summary, files, albums, tags, remote, syncPrefs)
                }
            }.onSuccess { snap ->
                val updatedSelected = _uiState.value.selectedFile?.let { cur ->
                    snap.files.firstOrNull { it.id == cur.id }
                }
                _uiState.update {
                    it.copy(
                        summary = snap.summary,
                        files = snap.files,
                        albums = snap.albums,
                        tags = snap.tags,
                        savedRemoteConfig = snap.remote,
                        syncPrefs = snap.syncPrefs,
                        selectedFile = updatedSelected,
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "刷新失败") }
            }
        }
    }

    fun refreshSecurityState() {
        val active = session ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val slots = active.listExtraSlots()
                    val logs = active.listAuditLogs(30u)
                    val bf = active.getBruteForcePolicy()
                    Triple(slots, logs, bf)
                }
            }.onSuccess { (slots, logs, bf) ->
                _uiState.update {
                    it.copy(
                        isDecoySession = active.isDecoy(),
                        hasDuressSpace = active.hasDuressSpace(),
                        extraSlots = slots,
                        auditLogs = logs,
                        bruteForcePolicy = bf,
                    )
                }
            }
        }
    }

    fun importCameraBitmap(bitmap: Bitmap) {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    val bytes = ByteArrayOutputStream().use { out ->
                        bitmap.compress(Bitmap.CompressFormat.JPEG, 92, out)
                        out.toByteArray()
                    }
                    active.importBytes("camera_${System.currentTimeMillis()}.jpg", "image/jpeg", bytes, null)
                }
            }.onSuccess {
                _uiState.update { it.copy(isBusy = false, statusMessage = "拍照已直入加密保管库（未经过系统相册）") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "拍照导入失败") }
            }
        }
    }

    fun cancelImport() {
        importJob?.cancel()
    }

    fun importUris(uris: List<Uri>) {
        val active = session ?: return
        if (uris.isEmpty() || importJob?.isActive == true) return
        val resolver = getApplication<Application>().contentResolver
        importJob = viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    importProgress = BatchImportProgress(0, uris.size, ""),
                    errorMessage = null,
                )
            }
            var imported = 0
            val importedMediaUris = mutableListOf<Uri>()
            try {
                withContext(Dispatchers.IO) {
                    val resolvedItems = uris.map { uri ->
                        val (name, sizeBytes) = queryDisplayNameAndSize(uri)
                        val resolvedName = name ?: "import_${System.currentTimeMillis()}"
                        val mime = resolver.getType(uri)
                        ResolvedImportItem(uri, resolvedName, sizeBytes, mime)
                    }
                    val allSizesKnown = resolvedItems.all { it.sizeBytes >= 0L }
                    val totalBytes = if (allSizesKnown) resolvedItems.sumOf { it.sizeBytes } else 0L
                    val totalFiles = resolvedItems.size
                    var cumulativeBytes = 0L

                    _uiState.update {
                        it.copy(
                            importProgress = BatchImportProgress(
                                completedFiles = 0,
                                totalFiles = totalFiles,
                                currentFileName = resolvedItems.first().name,
                                bytesProcessed = 0L,
                                totalBytes = totalBytes,
                            ),
                        )
                    }

                    for (item in resolvedItems) {
                        currentCoroutineContext().ensureActive()
                        _uiState.update {
                            it.copy(
                                importProgress = BatchImportProgress(
                                    completedFiles = imported,
                                    totalFiles = totalFiles,
                                    currentFileName = item.name,
                                    bytesProcessed = cumulativeBytes,
                                    totalBytes = totalBytes,
                                ),
                            )
                        }

                        val isSmallImage = item.mime?.startsWith("image/") == true &&
                            item.sizeBytes in 1..MAX_IN_MEMORY_IMAGE_BYTES

                        if (isSmallImage) {
                            val bytes = resolver.openInputStream(item.uri)?.use { it.readBytes() } ?: continue
                            active.importBytes(item.name, item.mime, bytes, null)
                            if (allSizesKnown) cumulativeBytes += item.sizeBytes
                        } else {
                            val meta = if (item.mime?.startsWith("video/") == true || item.mime?.startsWith("audio/") == true) {
                                extractAndroidMediaMeta(item.uri)
                            } else {
                                null
                            }
                            val baseBytes = cumulativeBytes
                            val written = streamImportUri(active, item.uri, item.name, item.mime, meta) { fileBytesWritten ->
                                if (allSizesKnown) {
                                    val currentTotal = (baseBytes + fileBytesWritten).coerceAtMost(totalBytes)
                                    _uiState.update {
                                        it.copy(
                                            importProgress = BatchImportProgress(
                                                completedFiles = imported,
                                                totalFiles = totalFiles,
                                                currentFileName = item.name,
                                                bytesProcessed = currentTotal,
                                                totalBytes = totalBytes,
                                            ),
                                        )
                                    }
                                }
                            }
                            if (allSizesKnown) {
                                cumulativeBytes += if (item.sizeBytes > 0L) item.sizeBytes else written
                            }
                        }

                        imported++
                        if (item.uri.scheme == "content" && item.uri.authority?.contains("media") == true) {
                            importedMediaUris.add(item.uri)
                        }
                        _uiState.update {
                            it.copy(
                                importProgress = BatchImportProgress(
                                    completedFiles = imported,
                                    totalFiles = totalFiles,
                                    currentFileName = item.name,
                                    bytesProcessed = cumulativeBytes,
                                    totalBytes = totalBytes,
                                ),
                            )
                        }
                    }
                }
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        importProgress = null,
                        statusMessage = "已加密导入 $imported 个文件",
                        pendingSourceDeleteUris = importedMediaUris,
                    )
                }
                refreshLibrary()
            } catch (_: CancellationException) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        importProgress = null,
                        statusMessage = "已取消批量导入（已完成 $imported / ${uris.size} 个文件）",
                        pendingSourceDeleteUris = importedMediaUris,
                    )
                }
                if (imported > 0) refreshLibrary()
            } catch (err: Throwable) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        importProgress = null,
                        errorMessage = err.message ?: "导入失败",
                        pendingSourceDeleteUris = importedMediaUris,
                    )
                }
                if (imported > 0) refreshLibrary()
            }
        }
    }

    private suspend fun streamImportUri(
        active: VaultSession,
        uri: Uri,
        filename: String,
        mime: String?,
        meta: MediaImportMeta?,
        onBytesWritten: (Long) -> Unit = {},
    ): Long {
        val resolver = getApplication<Application>().contentResolver
        val input = resolver.openInputStream(uri)
            ?: throw IllegalStateException("无法打开文件流：$filename")
        val writer = active.beginStreamImport(filename, mime, meta)
        var committed = false
        var totalWritten = 0L
        var lastReportMs = 0L
        try {
            input.use { stream ->
                val buffer = ByteArray(STREAM_CHUNK_BYTES)
                while (true) {
                    currentCoroutineContext().ensureActive()
                    val read = stream.read(buffer)
                    if (read <= 0) break
                    val payload = if (read == buffer.size) buffer.copyOf() else buffer.copyOf(read)
                    writer.writeChunk(payload)
                    totalWritten += read
                    val now = SystemClock.elapsedRealtime()
                    if (now - lastReportMs >= 50L) {
                        lastReportMs = now
                        onBytesWritten(totalWritten)
                    }
                }
            }
            onBytesWritten(totalWritten)
            writer.finish()
            committed = true
            return totalWritten
        } finally {
            if (!committed) writer.abort()
            writer.close()
        }
    }

    fun toggleFavorite(item: FileItem) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.setFavorite(item.id, !item.favorite) } }
                .onSuccess { refreshLibrary() }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun updateNote(fileId: String, note: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.setNote(fileId, note) } }
                .onSuccess {
                    _uiState.update { it.copy(statusMessage = "备注已加密保存") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun renameFile(fileId: String, newName: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.renameFile(fileId, newName) } }
                .onSuccess { updated ->
                    _uiState.update { it.copy(selectedFile = updated, statusMessage = "已重命名") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun addTag(fileId: String, tag: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.addTag(fileId, tag) } }
                .onSuccess { refreshLibrary() }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun removeTag(fileId: String, tag: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.removeTag(fileId, tag) } }
                .onSuccess { refreshLibrary() }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun addFileToAlbum(albumId: String, fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.addFileToAlbum(albumId, fileId) } }
                .onSuccess {
                    _uiState.update { it.copy(statusMessage = "已加入相册") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun removeFileFromAlbum(albumId: String, fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.removeFileFromAlbum(albumId, fileId) } }
                .onSuccess {
                    _uiState.update { it.copy(statusMessage = "已从相册移除") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun dismissPendingSourceDelete() {
        _uiState.update { it.copy(pendingSourceDeleteUris = emptyList()) }
    }

    fun onSourceDeleteResult(deleted: Boolean) {
        _uiState.update {
            it.copy(
                pendingSourceDeleteUris = emptyList(),
                statusMessage = if (deleted) "已清理系统原始明文文件" else "已保留系统原件",
            )
        }
    }

    fun createTextNote(title: String, content: String) {
        val active = session ?: return
        val cleanTitle = title.trim().ifEmpty { "note_${System.currentTimeMillis()}" }
        val fileName = if (cleanTitle.contains('.')) cleanTitle else "$cleanTitle.md"
        val mime = if (fileName.endsWith(".txt", ignoreCase = true)) "text/plain" else "text/markdown"
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    active.importBytes(fileName, mime, content.toByteArray(Charsets.UTF_8), null)
                }
            }.onSuccess { created ->
                _uiState.update { it.copy(isBusy = false, statusMessage = "已新建加密笔记：${created.name}") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "创建笔记失败") }
            }
        }
    }

    fun updateTextContent(fileId: String, content: String) {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { active.updateTextContent(fileId, content) }
            }.onSuccess { updated ->
                _uiState.update { it.copy(isBusy = false, selectedFile = updated, statusMessage = "文本内容已加密保存") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "保存文本失败") }
            }
        }
    }

    fun batchTrashFiles(fileIds: Collection<String>) {
        val active = session ?: return
        if (fileIds.isEmpty()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    fileIds.count { id -> active.trashFile(id) }
                }
            }.onSuccess { n ->
                _uiState.update { it.copy(isBusy = false, statusMessage = "已将 $n 个文件移入回收站") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message) }
            }
        }
    }

    fun batchDeletePermanently(fileIds: Collection<String>) {
        val active = session ?: return
        if (fileIds.isEmpty()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    fileIds.count { id -> active.deleteFilePermanently(id) }
                }
            }.onSuccess { n ->
                _uiState.update { it.copy(isBusy = false, statusMessage = "已彻底删除 $n 个文件") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message) }
            }
        }
    }

    fun batchAddFilesToAlbum(albumId: String, fileIds: Collection<String>) {
        val active = session ?: return
        if (fileIds.isEmpty()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    fileIds.forEach { id -> active.addFileToAlbum(albumId, id) }
                }
            }.onSuccess {
                _uiState.update { it.copy(isBusy = false, statusMessage = "已将 ${fileIds.size} 个文件加入相册") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message) }
            }
        }
    }

    fun batchRemoveFilesFromAlbum(albumId: String, fileIds: Collection<String>) {
        val active = session ?: return
        if (fileIds.isEmpty()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    fileIds.forEach { id -> active.removeFileFromAlbum(albumId, id) }
                }
            }.onSuccess {
                _uiState.update { it.copy(isBusy = false, statusMessage = "已从相册移除 ${fileIds.size} 个文件") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message) }
            }
        }
    }

    fun exportFileToUri(fileId: String, destUri: Uri) {
        val active = session ?: return
        val resolver = getApplication<Application>().contentResolver
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    streamDecryptToUri(active, fileId, destUri, resolver)
                }
            }.onSuccess {
                _uiState.update { it.copy(isBusy = false, statusMessage = "已安全解密导出至系统目录") }
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "导出失败") }
            }
        }
    }

    fun batchExportFilesToTree(fileIds: Collection<String>, treeUri: Uri) {
        val active = session ?: return
        if (fileIds.isEmpty()) return
        val app = getApplication<Application>()
        val resolver = app.contentResolver
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    val dir = DocumentFile.fromTreeUri(app, treeUri)
                        ?: throw IllegalStateException("无法访问所选目录")
                    var exported = 0
                    for (id in fileIds) {
                        val item = active.getFile(id)
                        val target = dir.createFile(item.mimeType.ifBlank { "application/octet-stream" }, item.name)
                            ?: continue
                        streamDecryptToUri(active, id, target.uri, resolver)
                        exported++
                    }
                    exported
                }
            }.onSuccess { count ->
                _uiState.update { it.copy(isBusy = false, statusMessage = "已批量解密导出 $count 个文件") }
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "批量导出失败") }
            }
        }
    }

    private fun streamDecryptToUri(
        active: VaultSession,
        fileId: String,
        destUri: Uri,
        resolver: android.content.ContentResolver,
    ) {
        val reader = active.openFileReader(fileId)
        try {
            val total = reader.plainSize().toLong()
            val out = resolver.openOutputStream(destUri)
                ?: throw IllegalStateException("无法打开导出目标流")
            out.use { stream ->
                var offset = 0L
                val chunkSize = STREAM_CHUNK_BYTES.toUInt()
                while (offset < total) {
                    val bytes = reader.readAt(offset.toULong(), chunkSize)
                    if (bytes.isEmpty()) break
                    stream.write(bytes)
                    offset += bytes.size
                }
            }
        } finally {
            reader.close()
        }
    }

    fun configureBackgroundSync(intervalMinutes: Long, wifiOnly: Boolean, chargingOnly: Boolean) {
        prefs.edit()
            .putLong("bg_sync_interval_min", intervalMinutes)
            .putBoolean("bg_sync_wifi_only", wifiOnly)
            .putBoolean("bg_sync_charging_only", chargingOnly)
            .apply()
        VaultBackgroundSyncWorker.schedulePeriodicSync(
            context = getApplication(),
            intervalMinutes = intervalMinutes,
            wifiOnly = wifiOnly,
            chargingOnly = chargingOnly,
        )
        _uiState.update {
            it.copy(
                bgSyncIntervalMinutes = intervalMinutes,
                bgSyncWifiOnly = wifiOnly,
                bgSyncChargingOnly = chargingOnly,
                statusMessage = if (intervalMinutes > 0L) "后台定时同步已启用（每 ${intervalMinutes} 分钟）" else "后台定时同步已关闭",
            )
        }
    }

    fun trashFile(fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.trashFile(fileId) } }
                .onSuccess {
                    _uiState.update { it.copy(selectedFile = null, statusMessage = "已移入回收站") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun restoreFile(fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.restoreFile(fileId) } }
                .onSuccess {
                    _uiState.update { it.copy(selectedFile = null, statusMessage = "已从回收站恢复") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun deletePermanently(fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.deleteFilePermanently(fileId) } }
                .onSuccess {
                    _uiState.update { it.copy(selectedFile = null, statusMessage = "已彻底删除") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun emptyTrash() {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.emptyTrash() } }
                .onSuccess { n ->
                    _uiState.update { it.copy(statusMessage = "已彻底清空回收站 ($n 个文件)") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun createAlbum(name: String) {
        val active = session ?: return
        if (name.isBlank()) return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.createAlbum(name.trim(), "") } }
                .onSuccess {
                    _uiState.update { it.copy(statusMessage = "已创建相册：$name") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun deleteAlbum(albumId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.deleteAlbum(albumId) } }
                .onSuccess {
                    _uiState.update { it.copy(selectedAlbumId = null, statusMessage = "已删除虚拟相册") }
                    refreshLibrary()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun cancelSync() {
        _uiState.update { it.copy(syncProgress = it.syncProgress?.copy(cancelling = true)) }
        session?.cancelSync()
    }

    private fun buildSyncProgressListener(): SyncProgressListener = object : SyncProgressListener {
        override fun onProgress(progress: SyncProgressDto) {
            _uiState.update { current ->
                current.copy(
                    syncProgress = SyncUiProgress(
                        phase = progress.phase,
                        done = progress.done.toLong(),
                        total = progress.total.toLong(),
                        bytesTransferred = progress.bytesTransferred.toLong(),
                        ratio = progress.ratio,
                        profileName = progress.profileName,
                        cancelling = current.syncProgress?.cancelling == true,
                    ),
                )
            }
        }
    }

    fun saveRemoteAndSync(config: RemoteSyncConfig, syncPrefs: SyncPrefsDto) {
        val active = session ?: return
        if (_uiState.value.syncProgress != null) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    syncProgress = SyncUiProgress(SyncPhaseDto.PREPARING, 0L, 0L, 0L, 0f),
                    showSyncDialog = false,
                    errorMessage = null,
                )
            }
            val listener = buildSyncProgressListener()
            runCatching {
                withContext(Dispatchers.IO) {
                    active.saveRemoteConfig(config)
                    active.setSyncPreferences(syncPrefs)
                    active.syncNowWithProgress(listener)
                }
            }.onSuccess { rep ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        syncProgress = null,
                        statusMessage = "同步完成：上传 ${rep.uploadedChunks} 块，下载 ${rep.downloadedChunks} 块",
                    )
                }
                refreshLibrary()
            }.onFailure { err ->
                Log.e("LimeVaultSync", "saveRemoteAndSync failed", err)
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        syncProgress = null,
                        errorMessage = err.message ?: "同步失败",
                    )
                }
            }
        }
    }

    fun syncNow() {
        val active = session ?: return
        if (_uiState.value.syncProgress != null) return
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    syncProgress = SyncUiProgress(SyncPhaseDto.PREPARING, 0L, 0L, 0L, 0f),
                    errorMessage = null,
                )
            }
            val listener = buildSyncProgressListener()
            runCatching { withContext(Dispatchers.IO) { active.syncNowWithProgress(listener) } }
                .onSuccess { rep ->
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            syncProgress = null,
                            statusMessage = "同步完成：上传 ${rep.uploadedChunks} 块，下载 ${rep.downloadedChunks} 块",
                        )
                    }
                    refreshLibrary()
                }
                .onFailure { err ->
                    Log.e("LimeVaultSync", "syncNow failed", err)
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            syncProgress = null,
                            errorMessage = err.message ?: "同步失败",
                        )
                    }
                }
        }
    }

    fun discoverP2pPeers() {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(p2pDiscovering = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    val wifi = getApplication<Application>().applicationContext
                        .getSystemService(Context.WIFI_SERVICE) as? WifiManager
                    val mcastLock = wifi?.createMulticastLock("limevault-mdns")?.apply {
                        setReferenceCounted(false)
                        acquire()
                    }
                    try {
                        active.discoverP2pPeers(3u)
                    } finally {
                        if (mcastLock?.isHeld == true) mcastLock.release()
                    }
                }
            }
                .onSuccess { peers ->
                    val msg = if (peers.isEmpty()) "局域网未发现同库设备" else "发现 ${peers.size} 台局域网设备"
                    _uiState.update { it.copy(p2pDiscovering = false, p2pPeers = peers, statusMessage = msg) }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(p2pDiscovering = false, errorMessage = err.message ?: "mDNS 扫描失败") }
                }
        }
    }

    fun syncWithP2pPeer(peerAddr: String) {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching { withContext(Dispatchers.IO) { active.syncWithP2pPeer(peerAddr) } }
                .onSuccess { rep ->
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            statusMessage = "P2P 直连同步完成：上传 ${rep.uploadedChunks} 块，下载 ${rep.downloadedChunks} 块",
                        )
                    }
                    refreshLibrary()
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "P2P 同步失败") }
                }
        }
    }

    fun hydrateFile(fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching { withContext(Dispatchers.IO) { active.hydrateFile(fileId) } }
                .onSuccess { bytes ->
                    _uiState.update { it.copy(isBusy = false, statusMessage = "已按需拉取原图 ($bytes B)") }
                    refreshLibrary()
                }
                .onFailure { err ->
                    Log.e("LimeVaultSync", "hydrateFile failed", err)
                    _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "按需拉取失败") }
                }
        }
    }

    fun sendToLanDrop(fileId: String, dropUrl: String) {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching { withContext(Dispatchers.IO) { active.sendToLanDrop(fileId, dropUrl) } }
                .onSuccess {
                    _uiState.update { it.copy(isBusy = false, statusMessage = "已端到端加密发送至桌面端 LAN Drop") }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "发送失败") }
                }
        }
    }

    fun changePassword(currentPw: String, newPw: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.changePassword(currentPw, newPw) } }
                .onSuccess {
                    _uiState.update { it.copy(statusMessage = "主密码已更新") }
                    refreshSecurityState()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun rotateRecoveryKey(currentPw: String, onRotated: (String) -> Unit) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.rotateRecoveryKey(currentPw) } }
                .onSuccess { key ->
                    onRotated(key)
                    _uiState.update { it.copy(statusMessage = "恢复密钥已轮换（旧密钥失效）") }
                    refreshSecurityState()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun splitShamirShares(recoveryKey: String, m: Int, n: Int, onResult: (List<String>) -> Unit) {
        runCatching {
            splitRecoveryKeyShares(recoveryKey, m.toUByte(), n.toUByte())
        }.onSuccess(onResult)
            .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
    }

    fun enrollGeneratedKeyfile(label: String, saveUri: Uri) {
        val active = session ?: return
        val resolver = getApplication<Application>().contentResolver
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val bytes = generateKeyfileBytes()
                    try {
                        resolver.openOutputStream(saveUri)?.use { it.write(bytes) }
                            ?: throw IllegalStateException("无法写入密钥文件")
                        active.addKeyfileSlot(label.ifBlank { "Android Keyfile" }, bytes)
                    } finally {
                        bytes.fill(0)
                    }
                }
            }.onSuccess {
                _uiState.update { it.copy(hasKeyfileSlots = true, statusMessage = "已生成并注册密钥文件槽位") }
                refreshSecurityState()
            }.onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun enrollExistingKeyfile(label: String, uri: Uri) {
        val active = session ?: return
        val resolver = getApplication<Application>().contentResolver
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val bytes = resolver.openInputStream(uri)?.use {
                        readBytesCapped(it, MAX_KEYFILE_BYTES)
                    } ?: throw IllegalStateException("无法读取密钥文件")
                    try {
                        active.addKeyfileSlot(label.ifBlank { "Keyfile" }, bytes)
                    } finally {
                        bytes.fill(0)
                    }
                }
            }.onSuccess {
                _uiState.update { it.copy(hasKeyfileSlots = true, statusMessage = "已注册密钥文件槽位") }
                refreshSecurityState()
            }.onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun removeKeySlot(slotIdHex: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.removeExtraSlot(slotIdHex) } }
                .onSuccess {
                    _uiState.update { it.copy(statusMessage = "已吊销密钥槽位") }
                    refreshSecurityState()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun setDuressPassword(realPw: String, duressPw: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.setDuressPassword(realPw, duressPw) } }
                .onSuccess {
                    _uiState.update { it.copy(hasDuressSpace = true, statusMessage = "已配置胁迫密码与独立诱饵空间") }
                    refreshSecurityState()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun clearDuressPassword() {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.clearDuressPassword() } }
                .onSuccess {
                    _uiState.update { it.copy(hasDuressSpace = false, statusMessage = "已移除胁迫诱饵空间") }
                    refreshSecurityState()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun updateBruteForcePolicy(policy: BruteForcePolicyDto) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.setBruteForcePolicy(policy) } }
                .onSuccess {
                    _uiState.update { it.copy(statusMessage = "防暴力破解策略已保存") }
                    refreshSecurityState()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun clearAuditLogs() {
        val active = session ?: return
        viewModelScope.launch {
            runCatching { withContext(Dispatchers.IO) { active.clearAuditLogs() } }
                .onSuccess { n ->
                    _uiState.update { it.copy(statusMessage = "已清空 $n 条审计日志") }
                    refreshSecurityState()
                }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    private fun queryDisplayNameAndSize(uri: Uri): Pair<String?, Long> {
        val resolver = getApplication<Application>().contentResolver
        val projection = arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE)
        return resolver.query(uri, projection, null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val name = if (!c.isNull(0)) c.getString(0) else null
                val size = if (!c.isNull(1)) c.getLong(1) else -1L
                name to size
            } else null to -1L
        } ?: (null to -1L)
    }

    private fun extractAndroidMediaMeta(uri: Uri): MediaImportMeta? {
        val retriever = MediaMetadataRetriever()
        return try {
            retriever.setDataSource(getApplication(), uri)
            val width = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_WIDTH)?.toUIntOrNull()
            val height = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_VIDEO_HEIGHT)?.toUIntOrNull()
            val duration = retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toULongOrNull()
            val frame = retriever.getFrameAtTime(0)
            val posterBytes = frame?.let { bmp ->
                ByteArrayOutputStream().use { out ->
                    bmp.compress(Bitmap.CompressFormat.JPEG, 82, out)
                    bmp.recycle()
                    out.toByteArray()
                }
            }
            MediaImportMeta(width, height, duration, null, posterBytes)
        } catch (_: Exception) {
            null
        } finally {
            runCatching { retriever.release() }
        }
    }

    override fun onCleared() {
        lockVault()
        super.onCleared()
    }

    companion object {
        private const val MAX_IN_MEMORY_IMAGE_BYTES = 24L * 1024L * 1024L
        private const val MAX_KEYFILE_BYTES = 1024 * 1024
        private const val STREAM_CHUNK_BYTES = 256 * 1024

        private fun readBytesCapped(stream: java.io.InputStream, maxBytes: Int): ByteArray {
            val out = ByteArrayOutputStream()
            val buf = ByteArray(16 * 1024)
            var total = 0
            while (true) {
                val n = stream.read(buf)
                if (n <= 0) break
                total += n
                if (total > maxBytes) {
                    throw IllegalStateException("密钥文件过大（最大 ${maxBytes / 1024} KiB）")
                }
                out.write(buf, 0, n)
            }
            return out.toByteArray()
        }
    }
}

private data class ResolvedImportItem(
    val uri: Uri,
    val name: String,
    val sizeBytes: Long,
    val mime: String?,
)

private data class LibrarySnapshot(
    val summary: VaultSummary,
    val files: List<FileItem>,
    val albums: List<AlbumItem>,
    val tags: List<TagSummaryItem>,
    val remote: RemoteSyncConfig?,
    val syncPrefs: SyncPrefsDto,
)
