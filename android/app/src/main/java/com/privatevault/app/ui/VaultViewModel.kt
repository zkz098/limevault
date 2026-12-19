package com.privatevault.app.ui

import android.app.Application
import android.graphics.Bitmap
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.provider.OpenableColumns
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import coil3.ImageLoader
import com.privatevault.app.media.createZeroDiskImageLoader
import com.privatevault.app.security.BiometricKeystore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.vault_mobile_ffi.AlbumItem
import uniffi.vault_mobile_ffi.FileItem
import uniffi.vault_mobile_ffi.GalleryFilter
import uniffi.vault_mobile_ffi.MediaImportMeta
import uniffi.vault_mobile_ffi.RemoteSyncConfig
import uniffi.vault_mobile_ffi.VaultSession
import uniffi.vault_mobile_ffi.VaultSummary
import uniffi.vault_mobile_ffi.cloneVaultFromRemote
import uniffi.vault_mobile_ffi.createVault
import uniffi.vault_mobile_ffi.openVault
import uniffi.vault_mobile_ffi.openVaultWithRecovery
import uniffi.vault_mobile_ffi.openVaultWithVmk
import uniffi.vault_mobile_ffi.vaultExists
import java.io.ByteArrayOutputStream
import java.io.File

data class VaultUiState(
    val hasExistingVault: Boolean = false,
    val isUnlocked: Boolean = false,
    val isBusy: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null,
    val newRecoveryKey: String? = null,
    val canBiometricUnlock: Boolean = false,
    val isBiometricEnrolled: Boolean = false,
    val summary: VaultSummary? = null,
    val filter: GalleryFilter = GalleryFilter.ALL,
    val selectedAlbumId: String? = null,
    val searchQuery: String = "",
    val files: List<FileItem> = emptyList(),
    val albums: List<AlbumItem> = emptyList(),
    val selectedFile: FileItem? = null,
    val showSyncDialog: Boolean = false,
    val savedRemoteConfig: RemoteSyncConfig? = null,
    val pendingShareCount: Int = 0,
)

class VaultViewModel(application: Application) : AndroidViewModel(application) {

    private val vaultDir: String = File(application.filesDir, "private_vault").absolutePath
    val biometricKeystore = BiometricKeystore(application)

    private var session: VaultSession? = null
    private val pendingSharedUris = mutableListOf<Uri>()

    val imageLoader: ImageLoader = createZeroDiskImageLoader(application) { session }

    private val _uiState = MutableStateFlow(
        VaultUiState(
            hasExistingVault = vaultExists(vaultDir),
            canBiometricUnlock = biometricKeystore.canUseBiometrics(),
            isBiometricEnrolled = biometricKeystore.isEnrolled(),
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

    fun createNewVault(password: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { createVault(vaultDir, password) }
            }.onSuccess { created ->
                session = created.session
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
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { openVault(vaultDir, password) }
            }.onSuccess { unlocked ->
                onSessionUnlocked(unlocked)
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "密码错误") }
            }
        }
    }

    fun unlockWithRecoveryKey(recoveryKey: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { openVaultWithRecovery(vaultDir, recoveryKey) }
            }.onSuccess { unlocked ->
                onSessionUnlocked(unlocked)
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "恢复密钥无效") }
            }
        }
    }

    fun unlockWithBiometrics(activity: FragmentActivity) {
        biometricKeystore.unlockVmk(
            activity = activity,
            onSuccess = { vmk ->
                viewModelScope.launch {
                    _uiState.update { it.copy(isBusy = true, errorMessage = null) }
                    runCatching {
                        withContext(Dispatchers.IO) { openVaultWithVmk(vaultDir, vmk) }
                    }.onSuccess { unlocked ->
                        onSessionUnlocked(unlocked)
                    }.onFailure { err ->
                        _uiState.update {
                            it.copy(isBusy = false, errorMessage = err.message ?: "生物识别解锁失败")
                        }
                    }
                }
            },
            onError = { msg ->
                _uiState.update { it.copy(errorMessage = msg) }
            },
        )
    }

    fun enrollBiometrics(activity: FragmentActivity) {
        val active = session ?: return
        val vmk = active.exportVmkBytes()
        biometricKeystore.enrollVmk(
            activity = activity,
            vmkBytes = vmk,
            onSuccess = {
                _uiState.update {
                    it.copy(isBiometricEnrolled = true, statusMessage = "已启用硬件生物识别解锁")
                }
            },
            onError = { msg ->
                _uiState.update { it.copy(errorMessage = msg) }
            },
        )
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
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "克隆失败") }
            }
        }
    }

    fun lockVault() {
        val old = session
        session = null
        old?.close()
        imageLoader.memoryCache?.clear()
        _uiState.update {
            VaultUiState(
                hasExistingVault = vaultExists(vaultDir),
                canBiometricUnlock = biometricKeystore.canUseBiometrics(),
                isBiometricEnrolled = biometricKeystore.isEnrolled(),
            )
        }
    }

    private fun onSessionUnlocked(unlocked: VaultSession) {
        session = unlocked
        _uiState.update {
            it.copy(
                hasExistingVault = true,
                isUnlocked = true,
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
        _uiState.update { it.copy(filter = filter, selectedAlbumId = null) }
        refreshLibrary()
    }

    fun selectAlbum(albumId: String?) {
        _uiState.update { it.copy(selectedAlbumId = albumId, filter = GalleryFilter.ALL) }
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

    fun refreshLibrary() {
        val active = session ?: return
        val state = _uiState.value
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    val summary = active.summary()
                    val files = active.listFiles(
                        filter = state.filter,
                        albumId = state.selectedAlbumId,
                        searchQuery = state.searchQuery.ifBlank { null },
                    )
                    val albums = active.listAlbums()
                    val remote = active.getRemoteConfig()
                    Triple(summary, files, albums) to remote
                }
            }.onSuccess { (triple, remote) ->
                val (summary, files, albums) = triple
                val updatedSelected = _uiState.value.selectedFile?.let { cur ->
                    files.firstOrNull { it.id == cur.id }
                }
                _uiState.update {
                    it.copy(
                        summary = summary,
                        files = files,
                        albums = albums,
                        savedRemoteConfig = remote,
                        selectedFile = updatedSelected,
                    )
                }
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "刷新失败") }
            }
        }
    }

    fun importUris(uris: List<Uri>) {
        val active = session ?: return
        if (uris.isEmpty()) return
        val resolver = getApplication<Application>().contentResolver
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            var imported = 0
            runCatching {
                withContext(Dispatchers.IO) {
                    for (uri in uris) {
                        val (name, sizeBytes) = queryDisplayNameAndSize(uri)
                        val resolvedName = name ?: "import_${System.currentTimeMillis()}"
                        val mime = resolver.getType(uri)
                        val isSmallImage = mime?.startsWith("image/") == true &&
                            sizeBytes in 1..MAX_IN_MEMORY_IMAGE_BYTES

                        if (isSmallImage) {
                            val bytes = resolver.openInputStream(uri)?.use { it.readBytes() } ?: continue
                            active.importBytes(resolvedName, mime, bytes, null)
                        } else {
                            val meta = if (mime?.startsWith("video/") == true || mime?.startsWith("audio/") == true) {
                                extractAndroidMediaMeta(uri)
                            } else {
                                null
                            }
                            streamImportUri(active, uri, resolvedName, mime, meta)
                        }
                        imported++
                    }
                }
            }.onSuccess {
                _uiState.update { it.copy(isBusy = false, statusMessage = "已加密导入 $imported 个文件") }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "导入失败") }
            }
        }
    }

    private fun streamImportUri(
        active: VaultSession,
        uri: Uri,
        filename: String,
        mime: String?,
        meta: MediaImportMeta?,
    ) {
        val resolver = getApplication<Application>().contentResolver
        val input = resolver.openInputStream(uri)
            ?: throw IllegalStateException("无法打开文件流：$filename")
        val writer = active.beginStreamImport(filename, mime, meta)
        var committed = false
        try {
            input.use { stream ->
                val buffer = ByteArray(STREAM_CHUNK_BYTES)
                while (true) {
                    val read = stream.read(buffer)
                    if (read <= 0) break
                    val payload = if (read == buffer.size) buffer.copyOf() else buffer.copyOf(read)
                    writer.writeChunk(payload)
                }
            }
            writer.finish()
            committed = true
        } finally {
            if (!committed) {
                writer.abort()
            }
            writer.close()
        }
    }

    fun toggleFavorite(item: FileItem) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { active.setFavorite(item.id, !item.favorite) }
            }.onSuccess { refreshLibrary() }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun updateNote(fileId: String, note: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { active.setNote(fileId, note) }
            }.onSuccess {
                _uiState.update { it.copy(statusMessage = "备注已加密保存") }
                refreshLibrary()
            }.onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun trashFile(fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { active.trashFile(fileId) }
            }.onSuccess {
                _uiState.update { it.copy(selectedFile = null, statusMessage = "已移入回收站") }
                refreshLibrary()
            }.onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun restoreFile(fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { active.restoreFile(fileId) }
            }.onSuccess {
                _uiState.update { it.copy(selectedFile = null, statusMessage = "已从回收站恢复") }
                refreshLibrary()
            }.onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun deletePermanently(fileId: String) {
        val active = session ?: return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { active.deleteFilePermanently(fileId) }
            }.onSuccess {
                _uiState.update { it.copy(selectedFile = null, statusMessage = "已彻底删除") }
                refreshLibrary()
            }.onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun createAlbum(name: String) {
        val active = session ?: return
        if (name.isBlank()) return
        viewModelScope.launch {
            runCatching {
                withContext(Dispatchers.IO) { active.createAlbum(name.trim(), "") }
            }.onSuccess {
                _uiState.update { it.copy(statusMessage = "已创建相册：$name") }
                refreshLibrary()
            }.onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun saveRemoteAndSync(config: RemoteSyncConfig) {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, showSyncDialog = false, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) {
                    active.saveRemoteConfig(config)
                    active.syncNow()
                }
            }.onSuccess { rep ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = "同步完成：上传 ${rep.uploadedChunks} 块，下载 ${rep.downloadedChunks} 块",
                    )
                }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "同步失败") }
            }
        }
    }

    fun syncNow() {
        val active = session ?: return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching {
                withContext(Dispatchers.IO) { active.syncNow() }
            }.onSuccess { rep ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = "同步完成：上传 ${rep.uploadedChunks} 块，下载 ${rep.downloadedChunks} 块",
                    )
                }
                refreshLibrary()
            }.onFailure { err ->
                _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "同步失败") }
            }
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
            } else {
                null to -1L
            }
        } ?: (null to -1L)
    }

    companion object {
        private const val MAX_IN_MEMORY_IMAGE_BYTES = 24L * 1024L * 1024L
        private const val STREAM_CHUNK_BYTES = 256 * 1024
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
            MediaImportMeta(
                width = width,
                height = height,
                durationMs = duration,
                capturedAtUnix = null,
                posterJpeg = posterBytes,
            )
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
}
