package com.limevault.app

import android.app.Activity
import android.content.ContentResolver
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.provider.MediaStore
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.limevault.app.ui.GalleryScreen
import com.limevault.app.ui.LockScreen
import com.limevault.app.ui.SecuritySettingsSheet
import com.limevault.app.ui.SyncDialog
import com.limevault.app.ui.VaultViewModel
import com.limevault.app.ui.ViewerScreen
import uniffi.vault_mobile_ffi.FileItem
import uniffi.vault_mobile_ffi.GalleryFilter

class MainActivity : FragmentActivity() {

    private val viewModel: VaultViewModel by viewModels()
    private val autoLockHandler = Handler(Looper.getMainLooper())
    private val autoLockRunnable = Runnable {
        if (viewModel.uiState.value.isUnlocked) {
            viewModel.lockVault()
        }
    }
    private var backgroundedAtElapsedMs: Long = 0L

    private val appLifecycleObserver = object : DefaultLifecycleObserver {
        override fun onStop(owner: LifecycleOwner) {
            autoLockHandler.removeCallbacks(autoLockRunnable)
            val timeoutSecs = viewModel.uiState.value.autoLockSeconds
            if (timeoutSecs > 0 && viewModel.uiState.value.isUnlocked) {
                backgroundedAtElapsedMs = SystemClock.elapsedRealtime()
                autoLockHandler.postDelayed(autoLockRunnable, timeoutSecs * 1000L)
            } else {
                backgroundedAtElapsedMs = 0L
            }
        }

        override fun onStart(owner: LifecycleOwner) {
            autoLockHandler.removeCallbacks(autoLockRunnable)
            if (backgroundedAtElapsedMs > 0L) {
                val timeoutSecs = viewModel.uiState.value.autoLockSeconds
                val elapsed = SystemClock.elapsedRealtime() - backgroundedAtElapsedMs
                if (timeoutSecs > 0 && elapsed >= timeoutSecs * 1000L && viewModel.uiState.value.isUnlocked) {
                    viewModel.lockVault()
                }
                backgroundedAtElapsedMs = 0L
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Prevent screenshots, screen recordings, and recents-switcher plaintext previews.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )

        ProcessLifecycleOwner.get().lifecycle.addObserver(appLifecycleObserver)
        handleShareIntent(intent)

        setContent {
            val colors = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()
            MaterialTheme(colorScheme = colors) {
                Surface {
                    val state by viewModel.uiState.collectAsState()
                    var pendingKeyfileLabel by remember { mutableStateOf("Android Keyfile") }
                    var pendingExportFile by remember { mutableStateOf<FileItem?>(null) }
                    var pendingBatchExportIds by remember { mutableStateOf<Set<String>>(emptySet()) }

                    val importLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.OpenMultipleDocuments(),
                    ) { uris -> viewModel.importUris(uris) }

                    val cameraLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.TakePicturePreview(),
                    ) { bmp ->
                        if (bmp != null) {
                            viewModel.importCameraBitmap(bmp)
                        }
                    }

                    val unlockKeyfileLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.OpenDocument(),
                    ) { uri -> if (uri != null) viewModel.unlockWithKeyfileUri(uri) }

                    val createKeyfileLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.CreateDocument("application/octet-stream"),
                    ) { uri -> if (uri != null) viewModel.enrollGeneratedKeyfile(pendingKeyfileLabel, uri) }

                    val attachKeyfileLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.OpenDocument(),
                    ) { uri -> if (uri != null) viewModel.enrollExistingKeyfile(pendingKeyfileLabel, uri) }

                    val exportSingleLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.CreateDocument("*/*"),
                    ) { uri ->
                        val target = pendingExportFile
                        pendingExportFile = null
                        if (uri != null && target != null) {
                            viewModel.exportFileToUri(target.id, uri)
                        }
                    }

                    val exportTreeLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.OpenDocumentTree(),
                    ) { treeUri ->
                        val ids = pendingBatchExportIds
                        pendingBatchExportIds = emptySet()
                        if (treeUri != null && ids.isNotEmpty()) {
                            viewModel.batchExportFilesToTree(ids, treeUri)
                        }
                    }

                    val deleteSourceLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.StartIntentSenderForResult(),
                    ) { res ->
                        viewModel.onSourceDeleteResult(res.resultCode == Activity.RESULT_OK)
                    }

                    val activeSession = viewModel.currentSession()
                    val selected = state.selectedFile

                    when {
                        !state.isUnlocked || activeSession == null -> {
                            LockScreen(
                                state = state,
                                onCreateVault = viewModel::createNewVault,
                                onUnlockPassword = viewModel::unlockWithPassword,
                                onUnlockRecovery = viewModel::unlockWithRecoveryKey,
                                onPickKeyfileUnlock = { unlockKeyfileLauncher.launch(arrayOf("*/*")) },
                                onUnlockBiometric = { viewModel.unlockWithBiometrics(this) },
                                onCloneRemote = viewModel::cloneFromRemote,
                            )
                        }

                        selected != null -> {
                            ViewerScreen(
                                item = selected,
                                albums = state.albums,
                                activeAlbumId = state.selectedAlbumId,
                                isInTrash = state.filter == GalleryFilter.TRASH,
                                session = activeSession,
                                imageLoader = viewModel.imageLoader,
                                onBack = { viewModel.openFile(null) },
                                onToggleFavorite = { viewModel.toggleFavorite(selected) },
                                onSaveNote = { note -> viewModel.updateNote(selected.id, note) },
                                onSaveTextContent = { text -> viewModel.updateTextContent(selected.id, text) },
                                onRename = { name -> viewModel.renameFile(selected.id, name) },
                                onAddTag = { tag -> viewModel.addTag(selected.id, tag) },
                                onRemoveTag = { tag -> viewModel.removeTag(selected.id, tag) },
                                onAddToAlbum = { aid -> viewModel.addFileToAlbum(aid, selected.id) },
                                onRemoveFromAlbum = { aid -> viewModel.removeFileFromAlbum(aid, selected.id) },
                                onExportFile = { file ->
                                    pendingExportFile = file
                                    exportSingleLauncher.launch(file.name)
                                },
                                onHydrate = { viewModel.hydrateFile(selected.id) },
                                onSendLanDrop = { url -> viewModel.sendToLanDrop(selected.id, url) },
                                onTrash = { viewModel.trashFile(selected.id) },
                                onRestore = { viewModel.restoreFile(selected.id) },
                                onDeletePermanently = { viewModel.deletePermanently(selected.id) },
                            )
                        }

                        else -> {
                            GalleryScreen(
                                state = state,
                                imageLoader = viewModel.imageLoader,
                                onFilterSelected = viewModel::setFilter,
                                onAlbumSelected = viewModel::selectAlbum,
                                onTagToggled = viewModel::toggleTag,
                                onCreateAlbum = viewModel::createAlbum,
                                onDeleteAlbum = viewModel::deleteAlbum,
                                onCreateNote = viewModel::createTextNote,
                                onEmptyTrash = viewModel::emptyTrash,
                                onSearchChange = viewModel::setSearchQuery,
                                onFileClick = viewModel::openFile,
                                onBatchTrash = viewModel::batchTrashFiles,
                                onBatchDeletePermanently = viewModel::batchDeletePermanently,
                                onBatchAddToAlbum = viewModel::batchAddFilesToAlbum,
                                onBatchRemoveFromAlbum = viewModel::batchRemoveFilesFromAlbum,
                                onBatchExport = { ids ->
                                    pendingBatchExportIds = ids
                                    exportTreeLauncher.launch(null)
                                },
                                onRequestDeleteSourceUris = { uris ->
                                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                                        runCatching {
                                            val pi = MediaStore.createDeleteRequest(contentResolver, uris)
                                            deleteSourceLauncher.launch(
                                                IntentSenderRequest.Builder(pi.intentSender).build(),
                                            )
                                        }.onFailure { viewModel.onSourceDeleteResult(false) }
                                    } else {
                                        val deleted = uris.count { uri ->
                                            runCatching { contentResolver.delete(uri, null, null) > 0 }.getOrDefault(false)
                                        }
                                        viewModel.onSourceDeleteResult(deleted > 0)
                                    }
                                },
                                onDismissPendingSourceDelete = viewModel::dismissPendingSourceDelete,
                                onImportClick = { importLauncher.launch(arrayOf("*/*")) },
                                onCancelImport = viewModel::cancelImport,
                                onCameraClick = { cameraLauncher.launch(null) },
                                onSyncClick = { viewModel.openSyncDialog(true) },
                                onCancelSync = viewModel::cancelSync,
                                onSecurityClick = { viewModel.openSecuritySheet(true) },
                                onLockClick = viewModel::lockVault,
                                onDismissRecoveryKey = viewModel::dismissRecoveryKey,
                                onClearBanner = viewModel::clearBanner,
                            )
                        }
                    }

                    if (state.showSyncDialog) {
                        SyncDialog(
                            initialConfig = state.savedRemoteConfig,
                            initialPrefs = state.syncPrefs,
                            bgSyncIntervalMinutes = state.bgSyncIntervalMinutes,
                            bgSyncWifiOnly = state.bgSyncWifiOnly,
                            bgSyncChargingOnly = state.bgSyncChargingOnly,
                            p2pPeers = state.p2pPeers,
                            p2pDiscovering = state.p2pDiscovering,
                            syncProgress = state.syncProgress,
                            onDismiss = { viewModel.openSyncDialog(false) },
                            onSaveAndSync = viewModel::saveRemoteAndSync,
                            onQuickSync = {
                                viewModel.openSyncDialog(false)
                                viewModel.syncNow()
                            },
                            onCancelSync = viewModel::cancelSync,
                            onConfigureBackgroundSync = viewModel::configureBackgroundSync,
                            onDiscoverP2p = viewModel::discoverP2pPeers,
                            onSyncP2pPeer = { addr ->
                                viewModel.openSyncDialog(false)
                                viewModel.syncWithP2pPeer(addr)
                            },
                        )
                    }

                    if (state.showSecuritySheet) {
                        SecuritySettingsSheet(
                            state = state,
                            onDismiss = { viewModel.openSecuritySheet(false) },
                            onEnrollBiometric = { viewModel.enrollBiometrics(this) },
                            onDisableBiometric = viewModel::disableBiometrics,
                            onAutoLockChange = viewModel::setAutoLockSeconds,
                            onVerifyAll = viewModel::verifyAllIntegrity,
                            onChangePassword = viewModel::changePassword,
                            onRotateRecovery = viewModel::rotateRecoveryKey,
                            onSplitShamir = viewModel::splitShamirShares,
                            onGenerateKeyfile = { label ->
                                pendingKeyfileLabel = label
                                createKeyfileLauncher.launch("vault.keyfile")
                            },
                            onAttachKeyfile = { label ->
                                pendingKeyfileLabel = label
                                attachKeyfileLauncher.launch(arrayOf("*/*"))
                            },
                            onRevokeSlot = viewModel::removeKeySlot,
                            onSetDuress = viewModel::setDuressPassword,
                            onClearDuress = viewModel::clearDuressPassword,
                            onUpdateBruteForce = viewModel::updateBruteForcePolicy,
                            onClearAuditLogs = viewModel::clearAuditLogs,
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleShareIntent(intent)
    }

    private fun handleShareIntent(intent: Intent?) {
        if (intent == null) return
        val sharedUris = when (intent.action) {
            Intent.ACTION_SEND -> {
                val uri = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra(Intent.EXTRA_STREAM)
                }
                listOfNotNull(uri)
            }
            Intent.ACTION_SEND_MULTIPLE -> {
                val list = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
                }
                list.orEmpty()
            }
            else -> emptyList()
        }.filter { it.scheme == ContentResolver.SCHEME_CONTENT }
        if (sharedUris.isNotEmpty()) {
            viewModel.enqueueSharedUris(sharedUris)
            intent.action = Intent.ACTION_MAIN
        }
    }

    override fun onDestroy() {
        autoLockHandler.removeCallbacks(autoLockRunnable)
        ProcessLifecycleOwner.get().lifecycle.removeObserver(appLifecycleObserver)
        super.onDestroy()
    }
}
