package com.limevault.app.ui

import android.net.Uri
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.AudioFile
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.FolderOff
import androidx.compose.material.icons.filled.FolderSpecial
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.NoteAdd
import androidx.compose.material.icons.filled.PlayCircleOutline
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.SelectAll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import coil3.ImageLoader
import coil3.compose.AsyncImage
import com.limevault.app.media.ThumbHashCache
import com.limevault.app.media.VaultImageRequest
import com.limevault.app.security.SensitiveClipboard
import uniffi.vault_mobile_ffi.FileItem
import uniffi.vault_mobile_ffi.GalleryFilter

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GalleryScreen(
    state: VaultUiState,
    imageLoader: ImageLoader,
    onFilterSelected: (GalleryFilter) -> Unit,
    onAlbumSelected: (String?) -> Unit,
    onTagToggled: (String) -> Unit,
    onCreateAlbum: (String) -> Unit,
    onDeleteAlbum: (String) -> Unit,
    onCreateNote: (String, String) -> Unit,
    onEmptyTrash: () -> Unit,
    onSearchChange: (String) -> Unit,
    onFileClick: (FileItem) -> Unit,
    onBatchTrash: (Set<String>) -> Unit,
    onBatchDeletePermanently: (Set<String>) -> Unit,
    onBatchAddToAlbum: (String, Set<String>) -> Unit,
    onBatchRemoveFromAlbum: (String, Set<String>) -> Unit,
    onBatchExport: (Set<String>) -> Unit,
    onRequestDeleteSourceUris: (List<Uri>) -> Unit,
    onDismissPendingSourceDelete: () -> Unit,
    onImportClick: () -> Unit,
    onCancelImport: () -> Unit,
    onCameraClick: () -> Unit,
    onSyncClick: () -> Unit,
    onCancelSync: () -> Unit,
    onSecurityClick: () -> Unit,
    onLockClick: () -> Unit,
    onDismissRecoveryKey: () -> Unit,
    onClearBanner: () -> Unit,
) {
    val context = LocalContext.current
    val snackbarHostState = remember { SnackbarHostState() }
    var showNewAlbumDialog by remember { mutableStateOf(false) }
    var showNewNoteDialog by remember { mutableStateOf(false) }
    var showBatchAlbumDialog by remember { mutableStateOf(false) }
    var selectedIds by remember { mutableStateOf<Set<String>>(emptySet()) }
    val inSelectionMode = selectedIds.isNotEmpty()

    LaunchedEffect(state.statusMessage, state.errorMessage) {
        val isError = state.errorMessage != null
        val msg = state.errorMessage ?: state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(
                message = msg,
                withDismissAction = isError,
                duration = if (isError) SnackbarDuration.Long else SnackbarDuration.Short,
            )
            onClearBanner()
        }
    }

    LaunchedEffect(state.filter, state.selectedAlbumId) {
        selectedIds = emptySet()
    }

    Scaffold(
        topBar = {
            if (inSelectionMode) {
                TopAppBar(
                    title = { Text("已选 ${selectedIds.size} 项") },
                    navigationIcon = {
                        IconButton(onClick = { selectedIds = emptySet() }) {
                            Icon(Icons.Default.Close, contentDescription = "取消多选")
                        }
                    },
                    actions = {
                        IconButton(onClick = {
                            selectedIds = if (selectedIds.size == state.files.size) {
                                emptySet()
                            } else {
                                state.files.map { it.id }.toSet()
                            }
                        }) {
                            Icon(Icons.Default.SelectAll, contentDescription = "全选")
                        }
                        if (state.filter != GalleryFilter.TRASH) {
                            IconButton(onClick = { showBatchAlbumDialog = true }) {
                                Icon(Icons.Default.FolderSpecial, contentDescription = "批量加入相册")
                            }
                            if (state.selectedAlbumId != null) {
                                IconButton(onClick = {
                                    onBatchRemoveFromAlbum(state.selectedAlbumId, selectedIds)
                                    selectedIds = emptySet()
                                }) {
                                    Icon(Icons.Default.FolderOff, contentDescription = "批量移出相册")
                                }
                            }
                            IconButton(onClick = {
                                onBatchExport(selectedIds)
                                selectedIds = emptySet()
                            }) {
                                Icon(Icons.Default.Download, contentDescription = "批量导出")
                            }
                            IconButton(onClick = {
                                onBatchTrash(selectedIds)
                                selectedIds = emptySet()
                            }) {
                                Icon(Icons.Default.Delete, contentDescription = "批量移入回收站")
                            }
                        } else {
                            IconButton(onClick = {
                                onBatchDeletePermanently(selectedIds)
                                selectedIds = emptySet()
                            }) {
                                Icon(Icons.Default.Delete, contentDescription = "批量彻底删除")
                            }
                        }
                    },
                )
            } else {
                TopAppBar(
                    title = {
                        val count = state.summary?.fileCount ?: 0uL
                        val title = if (state.isDecoySession) "LimeVault · ($count)" else "LimeVault ($count)"
                        Text(title)
                    },
                    actions = {
                        IconButton(onClick = onSecurityClick) {
                            Icon(Icons.Default.Security, contentDescription = "安全中心")
                        }
                        IconButton(onClick = onSyncClick) {
                            Icon(Icons.Default.CloudSync, contentDescription = "跨设备同步")
                        }
                        IconButton(onClick = onLockClick) {
                            Icon(Icons.Default.Lock, contentDescription = "立即锁定")
                        }
                    },
                )
            }
        },
        floatingActionButton = {
            if (!inSelectionMode) {
                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    SmallFloatingActionButton(onClick = { showNewNoteDialog = true }) {
                        Icon(Icons.Default.NoteAdd, contentDescription = "新建加密笔记")
                    }
                    SmallFloatingActionButton(onClick = onCameraClick) {
                        Icon(Icons.Default.CameraAlt, contentDescription = "加密直拍")
                    }
                    FloatingActionButton(onClick = {
                        if (state.importProgress == null) {
                            onImportClick()
                        }
                    }) {
                        Icon(Icons.Default.Add, contentDescription = "导入文件")
                    }
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbarHostState) },
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
        ) {
            val importProgress = state.importProgress
            if (importProgress != null) {
                ElevatedCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = "正在批量导入 (${importProgress.completedFiles}/${importProgress.totalFiles})",
                                style = MaterialTheme.typography.titleSmall,
                                modifier = Modifier.weight(1f),
                            )
                            Text(
                                text = "${importProgress.percent}%",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                            TextButton(onClick = onCancelImport) {
                                Text("取消")
                            }
                        }
                        if (importProgress.currentFileName.isNotEmpty()) {
                            Text(
                                text = importProgress.currentFileName,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        LinearProgressIndicator(
                            progress = { importProgress.fraction },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(6.dp),
                        )
                    }
                }
            }
            val syncProgress = state.syncProgress
            if (syncProgress != null) {
                ElevatedCard(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text(
                                text = syncProgress.titleText,
                                style = MaterialTheme.typography.titleSmall,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f),
                            )
                            if (!syncProgress.isIndeterminate) {
                                Text(
                                    text = "${syncProgress.percent}%",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                            TextButton(
                                onClick = onCancelSync,
                                enabled = !syncProgress.cancelling,
                            ) {
                                Text(if (syncProgress.cancelling) "取消中..." else "取消")
                            }
                        }
                        if (syncProgress.bytesText.isNotEmpty()) {
                            Text(
                                text = "已传输 ${syncProgress.bytesText}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        if (syncProgress.isIndeterminate) {
                            LinearProgressIndicator(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp),
                            )
                        } else {
                            LinearProgressIndicator(
                                progress = { syncProgress.fraction },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp),
                            )
                        }
                    }
                }
            }
            if (importProgress == null && syncProgress == null && state.isBusy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            OutlinedTextField(
                value = state.searchQuery,
                onValueChange = onSearchChange,
                placeholder = { Text("搜索文件名、备注或标签...") },
                leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 6.dp),
            )

            val filters = listOf(
                GalleryFilter.ALL to "全部",
                GalleryFilter.FAVORITES to "收藏",
                GalleryFilter.IMAGES to "图片",
                GalleryFilter.VIDEOS to "视频",
                GalleryFilter.AUDIO to "音频",
                GalleryFilter.DOCUMENTS to "文档",
                GalleryFilter.TRASH to "回收站",
            )
            LazyRow(
                contentPadding = PaddingValues(horizontal = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(filters) { (filter, label) ->
                    FilterChip(
                        selected = state.filter == filter && state.selectedAlbumId == null && state.selectedTags.isEmpty(),
                        onClick = { onFilterSelected(filter) },
                        label = { Text(label) },
                    )
                }
            }

            // Virtual albums & multi-select tags bar
            LazyRow(
                contentPadding = PaddingValues(horizontal = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                item {
                    FilterChip(
                        selected = false,
                        onClick = { showNewAlbumDialog = true },
                        leadingIcon = { Icon(Icons.Default.CreateNewFolder, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        label = { Text("新建相册") },
                    )
                }
                items(state.albums, key = { it.id }) { album ->
                    FilterChip(
                        selected = state.selectedAlbumId == album.id,
                        onClick = { onAlbumSelected(if (state.selectedAlbumId == album.id) null else album.id) },
                        label = { Text("${album.name} (${album.itemCount})") },
                    )
                }
                items(state.tags, key = { it.normalized }) { tag ->
                    FilterChip(
                        selected = tag.normalized in state.selectedTags,
                        onClick = { onTagToggled(tag.normalized) },
                        label = { Text("#${tag.displayName} (${tag.fileCount})") },
                    )
                }
            }

            if (state.selectedAlbumId != null) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp),
                    horizontalArrangement = Arrangement.End,
                ) {
                    TextButton(onClick = { onDeleteAlbum(state.selectedAlbumId) }) {
                        Icon(Icons.Default.Delete, contentDescription = null, modifier = Modifier.size(16.dp))
                        Text(" 删除当前相册")
                    }
                }
            }

            if (state.filter == GalleryFilter.TRASH && state.files.isNotEmpty()) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp),
                    horizontalArrangement = Arrangement.End,
                ) {
                    TextButton(onClick = onEmptyTrash) {
                        Icon(Icons.Default.DeleteSweep, contentDescription = null, modifier = Modifier.size(16.dp))
                        Text(" 清空回收站")
                    }
                }
            }

            Spacer(Modifier.height(4.dp))

            if (state.files.isEmpty()) {
                Box(
                    modifier = Modifier.fillMaxSize(),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = "暂无文件，点击右下角新建笔记、拍照直入或 + 加密导入",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            } else {
                LazyVerticalGrid(
                    columns = GridCells.Fixed(3),
                    contentPadding = PaddingValues(4.dp),
                    horizontalArrangement = Arrangement.spacedBy(3.dp),
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                    modifier = Modifier.fillMaxSize(),
                ) {
                    items(state.files, key = { it.id }) { item ->
                        val isSelected = item.id in selectedIds
                        GalleryTile(
                            item = item,
                            imageLoader = imageLoader,
                            isSelected = isSelected,
                            onClick = {
                                if (inSelectionMode) {
                                    selectedIds = if (isSelected) selectedIds - item.id else selectedIds + item.id
                                } else {
                                    onFileClick(item)
                                }
                            },
                            onLongClick = {
                                selectedIds = if (isSelected) selectedIds - item.id else selectedIds + item.id
                            },
                        )
                    }
                }
            }
        }
    }

    if (showNewAlbumDialog) {
        var albumName by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showNewAlbumDialog = false },
            title = { Text("新建虚拟相册") },
            text = {
                OutlinedTextField(
                    value = albumName,
                    onValueChange = { albumName = it },
                    label = { Text("相册名称") },
                    singleLine = true,
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onCreateAlbum(albumName)
                        showNewAlbumDialog = false
                    },
                ) { Text("创建") }
            },
            dismissButton = {
                TextButton(onClick = { showNewAlbumDialog = false }) { Text("取消") }
            },
        )
    }

    if (showNewNoteDialog) {
        var noteTitle by remember { mutableStateOf("") }
        var noteBody by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showNewNoteDialog = false },
            title = { Text("新建加密 Markdown 笔记") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = noteTitle,
                        onValueChange = { noteTitle = it },
                        label = { Text("标题（自动追加 .md）") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = noteBody,
                        onValueChange = { noteBody = it },
                        label = { Text("笔记内容") },
                        minLines = 5,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onCreateNote(noteTitle, noteBody)
                        showNewNoteDialog = false
                    },
                    enabled = noteTitle.isNotBlank() || noteBody.isNotBlank(),
                ) { Text("加密保存") }
            },
            dismissButton = {
                TextButton(onClick = { showNewNoteDialog = false }) { Text("取消") }
            },
        )
    }

    if (showBatchAlbumDialog) {
        AlertDialog(
            onDismissRequest = { showBatchAlbumDialog = false },
            title = { Text("将 ${selectedIds.size} 个文件加入相册") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (state.albums.isEmpty()) {
                        Text("暂无相册，请先新建相册。")
                    } else {
                        state.albums.forEach { alb ->
                            TextButton(
                                onClick = {
                                    onBatchAddToAlbum(alb.id, selectedIds)
                                    selectedIds = emptySet()
                                    showBatchAlbumDialog = false
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text("${alb.name} (${alb.itemCount})") }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showBatchAlbumDialog = false }) { Text("关闭") }
            },
        )
    }

    if (state.pendingSourceDeleteUris.isNotEmpty()) {
        AlertDialog(
            onDismissRequest = onDismissPendingSourceDelete,
            title = { Text("清理原始明文文件？") },
            text = {
                Text("已安全加密导入 ${state.pendingSourceDeleteUris.size} 个媒体文件。是否请求系统删除相册/存储中的原始明文副本？")
            },
            confirmButton = {
                TextButton(onClick = { onRequestDeleteSourceUris(state.pendingSourceDeleteUris) }) {
                    Text("清理原件")
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissPendingSourceDelete) { Text("保留原件") }
            },
        )
    }

    state.newRecoveryKey?.let { key ->
        AlertDialog(
            onDismissRequest = onDismissRecoveryKey,
            title = { Text("请备份恢复密钥") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("忘记主密码时，此密钥是解密保管库的唯一凭证：")
                    Text(
                        text = key,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    TextButton(
                        onClick = { SensitiveClipboard.copySensitive(context, "Recovery Key", key) },
                    ) { Text("安全复制（隐藏预览，30秒自动清空）") }
                }
            },
            confirmButton = {
                TextButton(onClick = onDismissRecoveryKey) { Text("我已保存") }
            },
        )
    }
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun GalleryTile(
    item: FileItem,
    imageLoader: ImageLoader,
    isSelected: Boolean,
    onClick: () -> Unit,
    onLongClick: () -> Unit,
) {
    val thumbPlaceholder = remember(item.id, item.thumbhash) {
        ThumbHashCache.getOrDecode(item.id, item.thumbhash)
    }

    Box(
        modifier = Modifier
            .aspectRatio(1f)
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .then(
                if (isSelected) Modifier.border(3.dp, MaterialTheme.colorScheme.primary)
                else Modifier
            )
            .combinedClickable(onClick = onClick, onLongClick = onLongClick),
    ) {
        if (item.hasThumbnail || item.isImage) {
            if (thumbPlaceholder != null) {
                Image(
                    bitmap = thumbPlaceholder,
                    contentDescription = null,
                    contentScale = ContentScale.Crop,
                    modifier = Modifier.fillMaxSize(),
                )
            }
            AsyncImage(
                model = VaultImageRequest(
                    fileId = item.id,
                    fullPreview = false,
                    mimeType = item.mimeType,
                ),
                imageLoader = imageLoader,
                contentDescription = item.name,
                contentScale = ContentScale.Crop,
                modifier = Modifier.fillMaxSize(),
            )
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(8.dp),
                verticalArrangement = Arrangement.Center,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                val icon = if (item.isAudio) Icons.Default.AudioFile else Icons.Default.Description
                Icon(icon, contentDescription = null, modifier = Modifier.size(32.dp))
                Spacer(Modifier.height(4.dp))
                Text(
                    text = item.name,
                    style = MaterialTheme.typography.labelSmall,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (item.isVideo) {
            Icon(
                imageVector = Icons.Default.PlayCircleOutline,
                contentDescription = "视频",
                tint = Color.White,
                modifier = Modifier
                    .align(Alignment.Center)
                    .size(36.dp),
            )
        }

        if (item.favorite) {
            Icon(
                imageVector = Icons.Default.Favorite,
                contentDescription = "已收藏",
                tint = Color(0xFFFF5252),
                modifier = Modifier
                    .align(Alignment.TopEnd)
                    .padding(4.dp)
                    .size(18.dp),
            )
        }

        if (isSelected) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color(0x44000000)),
            )
            Icon(
                imageVector = Icons.Default.CheckCircle,
                contentDescription = "已选择",
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier
                    .align(Alignment.TopStart)
                    .padding(6.dp)
                    .size(22.dp),
            )
        }
    }
}
