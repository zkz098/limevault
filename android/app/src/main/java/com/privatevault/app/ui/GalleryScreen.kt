package com.privatevault.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.filled.CloudSync
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayCircleOutline
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Security
import androidx.compose.material3.AlertDialog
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import coil3.ImageLoader
import coil3.compose.AsyncImage
import com.privatevault.app.media.VaultImageRequest
import uniffi.vault_mobile_ffi.FileItem
import uniffi.vault_mobile_ffi.GalleryFilter

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun GalleryScreen(
    state: VaultUiState,
    imageLoader: ImageLoader,
    onFilterSelected: (GalleryFilter) -> Unit,
    onAlbumSelected: (String?) -> Unit,
    onTagSelected: (String?) -> Unit,
    onCreateAlbum: (String) -> Unit,
    onDeleteAlbum: (String) -> Unit,
    onEmptyTrash: () -> Unit,
    onSearchChange: (String) -> Unit,
    onFileClick: (FileItem) -> Unit,
    onImportClick: () -> Unit,
    onCameraClick: () -> Unit,
    onSyncClick: () -> Unit,
    onSecurityClick: () -> Unit,
    onLockClick: () -> Unit,
    onDismissRecoveryKey: () -> Unit,
    onClearBanner: () -> Unit,
) {
    val snackbarHostState = remember { SnackbarHostState() }
    var showNewAlbumDialog by remember { mutableStateOf(false) }

    LaunchedEffect(state.statusMessage, state.errorMessage) {
        val msg = state.errorMessage ?: state.statusMessage
        if (msg != null) {
            snackbarHostState.showSnackbar(msg)
            onClearBanner()
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    val count = state.summary?.fileCount ?: 0uL
                    val title = if (state.isDecoySession) "Private Vault · ($count)" else "Private Vault ($count)"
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
        },
        floatingActionButton = {
            Column(
                horizontalAlignment = Alignment.End,
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                SmallFloatingActionButton(onClick = onCameraClick) {
                    Icon(Icons.Default.CameraAlt, contentDescription = "加密直拍")
                }
                FloatingActionButton(onClick = onImportClick) {
                    Icon(Icons.Default.Add, contentDescription = "导入文件")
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
            if (state.isBusy) {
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
                        selected = state.filter == filter && state.selectedAlbumId == null && state.selectedTag == null,
                        onClick = { onFilterSelected(filter) },
                        label = { Text(label) },
                    )
                }
            }

            // Virtual albums & tags bar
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
                        selected = state.selectedTag == tag.normalized,
                        onClick = { onTagSelected(if (state.selectedTag == tag.normalized) null else tag.normalized) },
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
                        text = "暂无文件，点击右下角拍照直入或 + 加密导入",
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
                        GalleryTile(
                            item = item,
                            imageLoader = imageLoader,
                            onClick = { onFileClick(item) },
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

    state.newRecoveryKey?.let { key ->
        AlertDialog(
            onDismissRequest = onDismissRecoveryKey,
            title = { Text("请备份恢复密钥") },
            text = {
                Column {
                    Text("忘记主密码时，此密钥是解密保管库的唯一凭证：")
                    Spacer(Modifier.height(8.dp))
                    Text(
                        text = key,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = onDismissRecoveryKey) { Text("我已保存") }
            },
        )
    }
}

@Composable
private fun GalleryTile(
    item: FileItem,
    imageLoader: ImageLoader,
    onClick: () -> Unit,
) {
    Box(
        modifier = Modifier
            .aspectRatio(1f)
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .clickable(onClick = onClick),
    ) {
        if (item.hasThumbnail || item.isImage) {
            AsyncImage(
                model = VaultImageRequest(fileId = item.id, fullPreview = false),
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
    }
}
