package com.privatevault.app.ui

import android.graphics.Bitmap
import android.graphics.pdf.PdfRenderer
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.rememberTransformableState
import androidx.compose.foundation.gestures.transformable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.EditNote
import androidx.compose.material.icons.filled.Favorite
import androidx.compose.material.icons.filled.FavoriteBorder
import androidx.compose.material.icons.filled.Restore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.media3.common.MediaItem
import androidx.media3.common.util.UnstableApi
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.ProgressiveMediaSource
import androidx.media3.ui.PlayerView
import coil3.ImageLoader
import coil3.compose.AsyncImage
import com.privatevault.app.media.VaultImageRequest
import com.privatevault.app.media.VaultMediaDataSource
import com.privatevault.app.media.VaultPdfProxy
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import uniffi.vault_mobile_ffi.FileItem
import uniffi.vault_mobile_ffi.VaultSession

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ViewerScreen(
    item: FileItem,
    isInTrash: Boolean,
    session: VaultSession,
    imageLoader: ImageLoader,
    onBack: () -> Unit,
    onToggleFavorite: () -> Unit,
    onSaveNote: (String) -> Unit,
    onTrash: () -> Unit,
    onRestore: () -> Unit,
    onDeletePermanently: () -> Unit,
) {
    var showNoteDialog by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(item.name, maxLines = 1) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    if (!isInTrash) {
                        IconButton(onClick = onToggleFavorite) {
                            Icon(
                                imageVector = if (item.favorite) Icons.Default.Favorite else Icons.Default.FavoriteBorder,
                                contentDescription = "收藏",
                                tint = if (item.favorite) Color(0xFFFF5252) else MaterialTheme.colorScheme.onSurface,
                            )
                        }
                        IconButton(onClick = { showNoteDialog = true }) {
                            Icon(Icons.Default.EditNote, contentDescription = "编辑备注")
                        }
                        IconButton(onClick = onTrash) {
                            Icon(Icons.Default.Delete, contentDescription = "移入回收站")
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
                .padding(padding),
            contentAlignment = Alignment.Center,
        ) {
            when {
                item.isImage -> ZoomableEncryptedImage(item = item, imageLoader = imageLoader)
                item.isVideo || item.isAudio -> ZeroDiskMediaPlayer(item = item, session = session)
                item.isPdf -> ZeroDiskPdfViewer(item = item, session = session)
                item.isText -> EncryptedTextViewer(item = item, session = session)
                else -> Text("暂不支持内联预览此类型：${item.mimeType}", color = Color.White)
            }
        }
    }

    if (showNoteDialog) {
        var noteDraft by remember(item.note) { mutableStateOf(item.note) }
        AlertDialog(
            onDismissRequest = { showNoteDialog = false },
            title = { Text("加密备注") },
            text = {
                OutlinedTextField(
                    value = noteDraft,
                    onValueChange = { noteDraft = it },
                    minLines = 3,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        onSaveNote(noteDraft)
                        showNoteDialog = false
                    },
                ) { Text("保存") }
            },
            dismissButton = {
                TextButton(onClick = { showNoteDialog = false }) { Text("取消") }
            },
        )
    }
}

@Composable
private fun ZoomableEncryptedImage(
    item: FileItem,
    imageLoader: ImageLoader,
) {
    var scale by remember { mutableFloatStateOf(1f) }
    var offset by remember { mutableStateOf(Offset.Zero) }
    val transformState = rememberTransformableState { zoomChange, panChange, _ ->
        scale = (scale * zoomChange).coerceIn(1f, 5f)
        offset = if (scale > 1f) offset + panChange else Offset.Zero
    }

    AsyncImage(
        model = VaultImageRequest(fileId = item.id, fullPreview = true),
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
private fun ZeroDiskMediaPlayer(
    item: FileItem,
    session: VaultSession,
) {
    val context = LocalContext.current
    val exoPlayer = remember(item.id) {
        val dataSourceFactory = VaultMediaDataSource.Factory(session, item.id)
        val mediaItem = MediaItem.Builder()
            .setUri(VaultMediaDataSource.buildUri(item.id))
            .setMimeType(item.mimeType)
            .build()
        val mediaSource = ProgressiveMediaSource.Factory(dataSourceFactory)
            .createMediaSource(mediaItem)

        ExoPlayer.Builder(context).build().apply {
            setMediaSource(mediaSource)
            prepare()
            playWhenReady = true
        }
    }

    DisposableEffect(item.id) {
        onDispose {
            exoPlayer.release()
        }
    }

    AndroidView(
        factory = { ctx ->
            PlayerView(ctx).apply {
                player = exoPlayer
            }
        },
        modifier = Modifier.fillMaxSize(),
    )
}

@Composable
private fun ZeroDiskPdfViewer(
    item: FileItem,
    session: VaultSession,
) {
    val context = LocalContext.current
    var pageIndex by remember(item.id) { mutableIntStateOf(0) }
    var pageCount by remember(item.id) { mutableIntStateOf(0) }
    var renderedBitmap by remember(item.id) { mutableStateOf<Bitmap?>(null) }

    val pdfHolder = remember(item.id) {
        runCatching {
            val proxy = VaultPdfProxy.open(context, session, item.id)
            val renderer = PdfRenderer(proxy.pfd)
            pageCount = renderer.pageCount
            proxy to renderer
        }.getOrNull()
    }

    DisposableEffect(item.id) {
        onDispose {
            renderedBitmap?.recycle()
            pdfHolder?.second?.close()
            pdfHolder?.first?.close()
        }
    }

    LaunchedEffect(item.id, pageIndex, pdfHolder) {
        val renderer = pdfHolder?.second ?: return@LaunchedEffect
        if (renderer.pageCount <= 0) return@LaunchedEffect
        val safePage = pageIndex.coerceIn(0, renderer.pageCount - 1)
        val bmp = withContext(Dispatchers.IO) {
            renderer.openPage(safePage).use { page ->
                val out = Bitmap.createBitmap(page.width * 2, page.height * 2, Bitmap.Config.ARGB_8888)
                out.eraseColor(android.graphics.Color.WHITE)
                page.render(out, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                out
            }
        }
        renderedBitmap?.recycle()
        renderedBitmap = bmp
    }

    Column(
        modifier = Modifier.fillMaxSize(),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.Center) {
            renderedBitmap?.let { bmp ->
                Image(
                    bitmap = bmp.asImageBitmap(),
                    contentDescription = "PDF Page ${pageIndex + 1}",
                    contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxSize(),
                )
            } ?: Text("正在解密渲染 PDF...", color = Color.White)
        }
        if (pageCount > 1) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(Color(0xCC111111))
                    .padding(8.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                TextButton(
                    onClick = { if (pageIndex > 0) pageIndex-- },
                    enabled = pageIndex > 0,
                ) { Text("上一页") }
                Text("${pageIndex + 1} / $pageCount", color = Color.White)
                TextButton(
                    onClick = { if (pageIndex + 1 < pageCount) pageIndex++ },
                    enabled = pageIndex + 1 < pageCount,
                ) { Text("下一页") }
            }
        }
    }
}

@Composable
private fun EncryptedTextViewer(
    item: FileItem,
    session: VaultSession,
) {
    var content by remember(item.id) { mutableStateOf("正在解密...") }
    LaunchedEffect(item.id) {
        content = withContext(Dispatchers.IO) {
            runCatching {
                session.readDisplayBytes(item.id).toString(Charsets.UTF_8)
            }.getOrElse { "读取失败：${it.message}" }
        }
    }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.surface)
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
    ) {
        Text(text = content, style = MaterialTheme.typography.bodyMedium)
        Spacer(Modifier.height(24.dp))
    }
}
