package com.privatevault.app.media

import android.graphics.Bitmap
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import uniffi.vault_mobile_ffi.decodeThumbhash
import java.nio.ByteBuffer

/**
 * Pure in-memory LRU cache of decoded ThumbHash placeholders (~32x32 RGBA bitmaps).
 * Cleared immediately when the vault locks.
 */
object ThumbHashCache {
    private val cache = LruCache<String, ImageBitmap>(256)

    fun getOrDecode(fileId: String, thumbhashBytes: ByteArray?): ImageBitmap? {
        if (thumbhashBytes == null || thumbhashBytes.isEmpty()) return null
        cache.get(fileId)?.let { return it }
        val decoded = runCatching { decodeThumbhash(thumbhashBytes) }.getOrNull() ?: return null
        val w = decoded.width.toInt()
        val h = decoded.height.toInt()
        if (w <= 0 || h <= 0 || decoded.rgba.size < w * h * 4) return null
        val bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888)
        bmp.copyPixelsFromBuffer(ByteBuffer.wrap(decoded.rgba))
        val imageBitmap = bmp.asImageBitmap()
        cache.put(fileId, imageBitmap)
        return imageBitmap
    }

    fun clear() {
        cache.evictAll()
    }
}
