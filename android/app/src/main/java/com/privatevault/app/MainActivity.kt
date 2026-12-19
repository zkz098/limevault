package com.privatevault.app

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import com.privatevault.app.ui.GalleryScreen
import com.privatevault.app.ui.LockScreen
import com.privatevault.app.ui.SyncDialog
import com.privatevault.app.ui.VaultViewModel
import com.privatevault.app.ui.ViewerScreen
import uniffi.vault_mobile_ffi.GalleryFilter

class MainActivity : FragmentActivity() {

    private val viewModel: VaultViewModel by viewModels()
    private var backgroundedAtMs: Long = 0L

    private val appLifecycleObserver = object : DefaultLifecycleObserver {
        override fun onStop(owner: LifecycleOwner) {
            backgroundedAtMs = System.currentTimeMillis()
        }

        override fun onStart(owner: LifecycleOwner) {
            if (backgroundedAtMs > 0L) {
                val elapsed = System.currentTimeMillis() - backgroundedAtMs
                if (elapsed >= AUTO_LOCK_TIMEOUT_MS && viewModel.uiState.value.isUnlocked) {
                    viewModel.lockVault()
                }
                backgroundedAtMs = 0L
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
                    val importLauncher = rememberLauncherForActivityResult(
                        contract = ActivityResultContracts.OpenMultipleDocuments(),
                    ) { uris ->
                        viewModel.importUris(uris)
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
                                onUnlockBiometric = { viewModel.unlockWithBiometrics(this) },
                                onCloneRemote = viewModel::cloneFromRemote,
                            )
                        }

                        selected != null -> {
                            ViewerScreen(
                                item = selected,
                                isInTrash = state.filter == GalleryFilter.TRASH,
                                session = activeSession,
                                imageLoader = viewModel.imageLoader,
                                onBack = { viewModel.openFile(null) },
                                onToggleFavorite = { viewModel.toggleFavorite(selected) },
                                onSaveNote = { note -> viewModel.updateNote(selected.id, note) },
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
                                onSearchChange = viewModel::setSearchQuery,
                                onFileClick = viewModel::openFile,
                                onImportClick = { importLauncher.launch(arrayOf("*/*")) },
                                onSyncClick = { viewModel.openSyncDialog(true) },
                                onEnrollBiometric = { viewModel.enrollBiometrics(this) },
                                onLockClick = viewModel::lockVault,
                                onDismissRecoveryKey = viewModel::dismissRecoveryKey,
                                onClearBanner = viewModel::clearBanner,
                            )
                        }
                    }

                    if (state.showSyncDialog) {
                        SyncDialog(
                            initialConfig = state.savedRemoteConfig,
                            onDismiss = { viewModel.openSyncDialog(false) },
                            onSaveAndSync = viewModel::saveRemoteAndSync,
                            onQuickSync = {
                                viewModel.openSyncDialog(false)
                                viewModel.syncNow()
                            },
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
        }
        if (sharedUris.isNotEmpty()) {
            viewModel.enqueueSharedUris(sharedUris)
            // Clear action so configuration changes don't re-import the same intent.
            intent.action = Intent.ACTION_MAIN
        }
    }

    override fun onDestroy() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(appLifecycleObserver)
        super.onDestroy()
    }

    companion object {
        private const val AUTO_LOCK_TIMEOUT_MS = 60_000L
    }
}
