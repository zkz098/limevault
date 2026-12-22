package com.limevault.app.ui

import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.rememberTransformableState
import androidx.compose.foundation.gestures.transformable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.CloudDownload
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.DriveFileRenameOutline
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.EditNote
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.FavoriteBorder
import androidx.compose.material.icons.filled.FolderSpecial
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Label
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import coil3.ImageLoader
import coil3.compose.AsyncImage
import com.limevault.app.media.VaultImageRequest
import com.limevault.app.media.VaultMediaDataSource
import com.limevault.app.media.VaultPdfProxy
import com.limevault.app.security.SensitiveClipboard
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import uniffi.vault_mobile_ffi.AlbumItem
import uniffi.vault_mobile_ffi.ExifDetailsDto
import uniffi.vault_mobile_ffi.FileItem
import uniffi.vault_mobile_ffi.VaultSession
import uniffi.vault_mobile_ffi.decodeQrFromImage
import java.io.ByteArrayOutputStream

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun ViewerScreen(
    item: FileItem,
    albums: List<AlbumItem>,
    activeAlbumId: String?,
    isInTrash: Boolean,
    session: VaultSession,
    imageLoader: ImageLoader,
    onBack: () -> Unit,
    onToggleFavorite: () -> Unit,
    onSaveNote: (String) -> Unit,
    onSaveTextContent: (String) -> Unit,
    onRename: (String) -> Unit,
    onAddTag: (String) -> Unit,
    onRemoveTag: (String) -> Unit,
    onAddToAlbum: (String) -> Unit,
    onRemoveFromAlbum: (String) -> Unit,
    onExportFile: (FileItem) -> Unit,
    onHydrate: () -> Unit,
    onSendLanDrop: (String) -> Unit,
    onTrash: () -> Unit,
    onRestore: () -> Unit,
    onDeletePermanently: () -> Unit,
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var showNoteDialog by remember { mutableStateOf(false) }
    var showRenameDialog by remember { mutableStateOf(false) }
    var showTagDialog by remember { mutableStateOf(false) }
    var showAlbumDialog by remember { mutableStateOf(false) }
    var showLanDropDialog by remember { mutableStateOf(false) }
    var showExifDialog by remember { mutableStateOf(false) }
    var showOverflowMenu by remember(item.id) { mutableStateOf(false) }
    var isEditingText by remember(item.id) { mutableStateOf(false) }
    val isHydrated = remember(item.id, item.plainSize) {
        runCatching { session.isFileHydrated(item.id) }.getOrDefault(true)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = item.name,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    if (!isHydrated) {
                        IconButton(onClick = onHydrate) {
                            Icon(Icons.Default.CloudDownload, contentDescription = "拉取原件")
                        }
                    }
                    if (!isInTrash) {
                        if (item.isText) {
                            IconButton(onClick = { isEditingText = !isEditingText }) {
                                Icon(Icons.Default.Edit, contentDescription = "编辑文本")
                            }
                        }
                        IconButton(onClick = onToggleFavorite) {
                            Icon(
                                imageVector = if (item.favorite) Icons.Default.Favorite else Icons.Default.FavoriteBorder,
                                contentDescription = "收藏",
                                tint = if (item.favorite) Color(0xFFFF5252) else MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        Box {
                            IconButton(onClick = { showOverflowMenu = true }) {
                                Icon(Icons.Default.MoreVert, contentDescription = "更多操作")
                            }
                            DropdownMenu(
                                expanded = showOverflowMenu,
                                onDismissRequest = { showOverflowMenu = false },
                            ) {
                                DropdownMenuItem(
                                    text = { Text("详情与 EXIF") },
                                    leadingIcon = { Icon(Icons.Default.Info, contentDescription = null) },
                                    onClick = {
                                        showOverflowMenu = false
                                        showExifDialog = true
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("安全导出") },
                                    leadingIcon = { Icon(Icons.Default.Download, contentDescription = null) },
                                    onClick = {
                                        showOverflowMenu = false
                                        onExportFile(item)
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("管理标签") },
                                    leadingIcon = { Icon(Icons.Default.Label, contentDescription = null) },
                                    onClick = {
                                        showOverflowMenu = false
                                        showTagDialog = true
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("虚拟相册") },
                                    leadingIcon = { Icon(Icons.Default.FolderSpecial, contentDescription = null) },
                                    onClick = {
                                        showOverflowMenu = false
                                        showAlbumDialog = true
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("加密备注") },
                                    leadingIcon = { Icon(Icons.Default.EditNote, contentDescription = null) },
                                    onClick = {
                                        showOverflowMenu = false
                                        showNoteDialog = true
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("重命名") },
                                    leadingIcon = { Icon(Icons.Default.DriveFileRenameOutline, contentDescription = null) },
                                    onClick = {
                                        showOverflowMenu = false
                                        showRenameDialog = true
                                    },
                                )
                                DropdownMenuItem(
                                    text = { Text("发送到桌面") },
                                    leadingIcon = { Icon(Icons.AutoMirrored.Filled.Send, contentDescription = null) },
                                    onClick = {
                                        showOverflowMenu = false
                                        showLanDropDialog = true
                                    },
                                )
                                HorizontalDivider()
                                DropdownMenuItem(
                                    text = { Text("移入回收站", color = MaterialTheme.colorScheme.error) },
                                    leadingIcon = {
                                        Icon(
                                            Icons.Default.Delete,
                                            contentDescription = null,
                                            tint = MaterialTheme.colorScheme.error,
                                        )
                                    },
                                    onClick = {
                                        showOverflowMenu = false
                                        onTrash()
                                    },
                                )
                            }
                        }
                    } else {
                        IconButton(onClick = onRestore) {
                            Icon(Icons.Default.Restore, contentDescription = "恢复")
                        }
                        IconButton(onClick = onDeletePermanently) {
                            Icon(Icons.Default.DeleteForever, contentDescription = "彻底删除")
                        }
                    }
                },
            )
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black)
                .padding(padding)
                .clipToBounds(),
            contentAlignment = Alignment.Center,
        ) {
            when {
                item.isImage -> ZoomableEncryptedImage(item = item, imageLoader = imageLoader)
                item.isVideo || item.isAudio -> ZeroDiskMediaPlayer(item = item, session = session)
                item.isPdf -> ZeroDiskPdfViewer(item = item, session = session)
                item.isText -> EncryptedTextViewer(
                    item = item,
                    session = session,
                    isEditing = isEditingText,
                    onSave = { updated ->
                        onSaveTextContent(updated)
                        isEditingText = false
                    },
                    onCancelEdit = { isEditingText = false },
                )
                else -> Text("暂不支持内联预览此类型：${item.mimeType}", color = Color.White)
            }
        }
    }

    if (showExifDialog) {
        var exif by remember(item.id) { mutableStateOf<ExifDetailsDto?>(null) }
        var loading by remember(item.id) { mutableStateOf(item.isImage) }
        LaunchedEffect(item.id) {
            if (item.isImage) {
                exif = withContext(Dispatchers.IO) {
                    runCatching { session.extractFileExif(item.id) }.getOrNull()
                }
                loading = false
            }
        }
        AlertDialog(
            onDismissRequest = { showExifDialog = false },
            title = { Text("文件详情与 EXIF 元数据") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("文件名：${item.name}", style = MaterialTheme.typography.bodySmall)
                    Text("类型：${item.mimeType}", style = MaterialTheme.typography.bodySmall)
                    Text("大小：${formatBytes(item.plainSize.toLong())}", style = MaterialTheme.typography.bodySmall)
                    if (item.width > 0u && item.height > 0u) {
                        Text("分辨率：${item.width} × ${item.height}", style = MaterialTheme.typography.bodySmall)
                    }
                    if (item.isImage) {
                        Spacer(Modifier.height(4.dp))
                        when {
                            loading -> Text("正在解析 EXIF...", style = MaterialTheme.typography.bodySmall)
                            exif?.hasDetails == true -> {
                                val e = exif!!
                                e.camera?.let { Text("相机：$it", style = MaterialTheme.typography.bodySmall) }
                                e.lens?.let { Text("镜头：$it", style = MaterialTheme.typography.bodySmall) }
                                e.exposure?.let { Text("曝光：$it", style = MaterialTheme.typography.bodySmall) }
                                e.capturedAt?.let { Text("拍摄时间：$it", style = MaterialTheme.typography.bodySmall) }
                                e.software?.let { Text("软件：$it", style = MaterialTheme.typography.bodySmall) }
                                e.gpsCoords?.let { Text("GPS 坐标：$it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.primary) }
                            }
                            else -> Text("未检测到 EXIF / GPS 元数据", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            },
            confirmButton = { TextButton(onClick = { showExifDialog = false }) { Text("关闭") } },
        )
    }

    if (showNoteDialog) {
        var noteDraft by remember(item.note) { mutableStateOf(item.note) }
        AlertDialog(
            onDismissRequest = { showNoteDialog = false },
            title = { Text("加密备注") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedTextField(
                        value = noteDraft,
                        onValueChange = { noteDraft = it },
                        minLines = 3,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    if (noteDraft.isNotBlank()) {
                        TextButton(
                            onClick = { SensitiveClipboard.copySensitive(context, "Vault Note", noteDraft) },
                        ) { Text("安全复制备注（30s 自动清空）") }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { onSaveNote(noteDraft); showNoteDialog = false }) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showNoteDialog = false }) { Text("取消") }
            },
        )
    }

    if (showRenameDialog) {
        var nameDraft by remember(item.name) { mutableStateOf(item.name) }
        AlertDialog(
            onDismissRequest = { showRenameDialog = false },
            title = { Text("重命名文件") },
            text = {
                OutlinedTextField(
                    value = nameDraft,
                    onValueChange = { nameDraft = it },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(onClick = { onRename(nameDraft); showRenameDialog = false }) { Text("确定") }
            },
            dismissButton = {
                TextButton(onClick = { showRenameDialog = false }) { Text("取消") }
            },
        )
    }

    if (showTagDialog) {
        var newTag by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showTagDialog = false },
            title = { Text("管理标签") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        item.tags.forEach { t ->
                            AssistChip(
                                onClick = { onRemoveTag(t) },
                                label = { Text("#$t ×") },
                            )
                        }
                    }
                    OutlinedTextField(
                        value = newTag,
                        onValueChange = { newTag = it },
                        label = { Text("添加新标签") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        if (newTag.isNotBlank()) {
                            onAddTag(newTag.trim())
                            newTag = ""
                        }
                    },
                ) { Text("添加") }
            },
            dismissButton = {
                TextButton(onClick = { showTagDialog = false }) { Text("完成") }
            },
        )
    }

    if (showAlbumDialog) {
        AlertDialog(
            onDismissRequest = { showAlbumDialog = false },
            title = { Text("虚拟相册管理") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (activeAlbumId != null) {
                        OutlinedButton(
                            onClick = { onRemoveFromAlbum(activeAlbumId); showAlbumDialog = false },
                            modifier = Modifier.fillMaxWidth(),
                        ) { Text("从当前相册移除此文件") }
                    }
                    if (albums.isEmpty()) {
                        Text("暂无虚拟相册，请在图库页面先创建相册。")
                    } else {
                        albums.forEach { alb ->
                            TextButton(
                                onClick = { onAddToAlbum(alb.id); showAlbumDialog = false },
                                modifier = Modifier.fillMaxWidth(),
                            ) { Text("加入：${alb.name} (${alb.itemCount})") }
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showAlbumDialog = false }) { Text("关闭") }
            },
        )
    }

    if (showLanDropDialog) {
        var dropUrl by remember { mutableStateOf("https://") }
        var scanStatus by remember { mutableStateOf<String?>(null) }
        val qrCameraLauncher = rememberLauncherForActivityResult(
            contract = ActivityResultContracts.TakePicturePreview(),
        ) { bmp ->
            if (bmp != null) {
                scope.launch {
                    scanStatus = "正在离线解码二维码..."
                    val decoded = withContext(Dispatchers.IO) {
                        val bytes = ByteArrayOutputStream().use { out ->
                            bmp.compress(Bitmap.CompressFormat.JPEG, 92, out)
                            out.toByteArray()
                        }
                        runCatching { decodeQrFromImage(bytes) }.getOrDefault(emptyList())
                    }
                    val found = decoded.firstOrNull {
                        it.startsWith("https://") && it.contains('#') && it.contains("&fp=")
                    } ?: decoded.firstOrNull { it.startsWith("https://") && it.contains('#') }
                    if (found != null) {
                        dropUrl = found
                        scanStatus = "已识别 LAN Drop 链接"
                    } else {
                        scanStatus = "未识别到有效二维码，请对准桌面端 LAN Drop 二维码重试"
                    }
                }
            }
        }
        AlertDialog(
            onDismissRequest = { showLanDropDialog = false },
            title = { Text("局域网加密发送到桌面端") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("扫码或粘贴桌面端 LAN Drop 显示的完整 URL（含 #密钥片段）：", style = MaterialTheme.typography.bodySmall)
                    OutlinedButton(
                        onClick = { qrCameraLauncher.launch(null) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Icon(Icons.Default.QrCodeScanner, contentDescription = null)
                        Text(" 拍照扫描桌面端二维码")
                    }
                    scanStatus?.let {
                        Text(it, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                    }
                    OutlinedTextField(
                        value = dropUrl,
                        onValueChange = { dropUrl = it },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { onSendLanDrop(dropUrl); showLanDropDialog = false }) { Text("加密发送") }
            },
            dismissButton = {
                TextButton(onClick = { showLanDropDialog = false }) { Text("取消") }
            },
        )
    }
}

@Composable
private fun ZoomableEncryptedImage(item: FileItem, imageLoader: ImageLoader) {
    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }
    val transformState = rememberTransformableState { zoomChange, panChange, _ ->
        scale = (scale * zoomChange).coerceIn(1f, 5f)
        offset = if (scale > 1f) offset + panChange else Offset.Zero
    }
    AsyncImage(
        model = VaultImageRequest(
            fileId = item.id,
            fullPreview = true,
            mimeType = item.mimeType,
        ),
        imageLoader = imageLoader,
        contentDescription = item.name,
        contentScale = ContentScale.Fit,
        modifier = Modifier
            .fillMaxSize()
            .graphicsLayer(
                scaleX = scale,
                scaleY = scale,
                translationX = offset.x,
                translationY = offset.y,
            )
            .transformable(state = transformState),
    )
}

@androidx.annotation.OptIn(UnstableApi::class)
@Composable
private fun ZeroDiskMediaPlayer(item: FileItem, session: VaultSession) {
    val context = LocalContext.current
    val exoPlayer = remember(item.id) {
        val dataSourceFactory = VaultMediaDataSource.Factory(session, item.id)
        val mediaItem = MediaItem.Builder()
            .setUri(VaultMediaDataSource.buildUri(item.id))
            .setMimeType(item.mimeType)
            .build()
        val mediaSource = ProgressiveMediaSource.Factory(dataSourceFactory).createMediaSource(mediaItem)
        ExoPlayer.Builder(context).build().apply {
            setMediaSource(mediaSource)
            prepare()
            playWhenReady = true
        }
    }
    DisposableEffect(item.id) { onDispose { exoPlayer.release() } }
    AndroidView(factory = { ctx -> PlayerView(ctx).apply { player = exoPlayer } }, modifier = Modifier.fillMaxSize())
}

@Composable
private fun ZeroDiskPdfViewer(item: FileItem, session: VaultSession) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var pageIndex by remember(item.id) { mutableIntStateOf(0) }
    var pageCount by remember(item.id) { mutableIntStateOf(0) }
    var renderedBitmap by remember(item.id) { mutableStateOf<Bitmap?>(null) }

    val renderMutex = remember(item.id) { Mutex() }
    var closed = remember(item.id) { false }
    val pdfHolder = remember(item.id) {
        var proxy: VaultPdfProxy? = null
        runCatching {
            proxy = VaultPdfProxy.open(context, session, item.id)
            val renderer = PdfRenderer(proxy!!.pfd)
            pageCount = renderer.pageCount
            proxy!! to renderer
        }.onFailure {
            runCatching { proxy?.close() }
        }.getOrNull()
    }
    DisposableEffect(item.id) {
        onDispose {
            renderedBitmap?.recycle()
            renderedBitmap = null
            scope.launch(Dispatchers.IO) {
                renderMutex.withLock {
                    closed = true
                    runCatching { pdfHolder?.second?.close() }
                    runCatching { pdfHolder?.first?.close() }
                }
            }
        }
    }
    LaunchedEffect(item.id, pageIndex, pdfHolder) {
        val renderer = pdfHolder?.second ?: return@LaunchedEffect
        val bmp = withContext(Dispatchers.IO) {
            renderMutex.withLock {
                if (closed || renderer.pageCount <= 0) return@withLock null
                val safePage = pageIndex.coerceIn(0, renderer.pageCount - 1)
                renderer.openPage(safePage).use { page ->
                    val maxEdge = 2048f
                    val rawW = (page.width * 2).coerceAtLeast(1)
                    val rawH = (page.height * 2).coerceAtLeast(1)
                    val scale = minOf(1f, maxEdge / maxOf(rawW, rawH).toFloat())
                    val dstW = (rawW * scale).toInt().coerceAtLeast(1)
                    val dstH = (rawH * scale).toInt().coerceAtLeast(1)
                    val out = Bitmap.createBitmap(dstW, dstH, Bitmap.Config.ARGB_8888)
                    out.eraseColor(android.graphics.Color.WHITE)
                    page.render(out, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                    out
                }
            }
        } ?: return@LaunchedEffect
        renderedBitmap?.recycle()
        renderedBitmap = bmp
    }
    Column(modifier = Modifier.fillMaxSize(), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.Center) {
            renderedBitmap?.let { bmp ->
                Image(bitmap = bmp.asImageBitmap(), contentDescription = "PDF Page ${pageIndex + 1}", contentScale = ContentScale.Fit, modifier = Modifier.fillMaxSize())
            } ?: Text("正在解密渲染 PDF...", color = Color.White)
        }
        if (pageCount > 1) {
            Row(
                modifier = Modifier.fillMaxWidth().background(Color(0xCC111111)).padding(8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(onClick = { if (pageIndex > 0) pageIndex-- }, enabled = pageIndex > 0) { Text("上一页") }
                Text("${pageIndex + 1} / $pageCount", color = Color.White)
                TextButton(onClick = { if (pageIndex + 1 < pageCount) pageIndex++ }, enabled = pageIndex + 1 < pageCount) { Text("下一页") }
            }
        }
    }
}

@Composable
private fun EncryptedTextViewer(
    item: FileItem,
    session: VaultSession,
    isEditing: Boolean,
    onSave: (String) -> Unit,
    onCancelEdit: () -> Unit,
) {
    var content by remember(item.id, item.plainSize) { mutableStateOf("正在解密...") }
    var draft by remember(item.id, item.plainSize) { mutableStateOf("") }
    LaunchedEffect(item.id, item.plainSize) {
        val loaded = withContext(Dispatchers.IO) {
            runCatching { session.readDisplayBytes(item.id).toString(Charsets.UTF_8) }
                .getOrElse { "读取失败：${it.message}" }
        }
        content = loaded
        draft = loaded
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surface)
            .padding(16.dp),
    ) {
        if (isEditing) {
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it },
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            )
            Spacer(Modifier.height(8.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.End,
            ) {
                TextButton(onClick = { draft = content; onCancelEdit() }) { Text("取消") }
                TextButton(onClick = { onSave(draft) }) { Text("加密保存") }
            }
        } else {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState()),
            ) {
                Text(text = content, style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(24.dp))
            }
        }
    }
}
