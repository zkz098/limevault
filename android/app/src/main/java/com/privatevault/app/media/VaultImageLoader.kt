package com.privatevault.app.media

import android.content.Context
import coil3.ImageLoader
import coil3.decode.DataSource
import coil3.decode.ImageSource
import coil3.fetch.FetchResult
import coil3.fetch.Fetcher
import coil3.fetch.SourceFetchResult
import coil3.key.Keyer
import coil3.memory.MemoryCache
import coil3.request.CachePolicy
import coil3.request.Options
import okio.Buffer
import okio.FileSystem
import uniffi.vault_mobile_ffi.VaultSession

data class VaultImageRequest(
    val fileId: String,
    val fullPreview: Boolean = false,
)

/**
 * Builds a Coil 3 ImageLoader with disk caching strictly disabled so decrypted thumbnails
 * and previews are never written to flash storage.
 */
fun createZeroDiskImageLoader(
    context: Context,
    sessionProvider: () -> VaultSession?,
): ImageLoader {
    return ImageLoader.Builder(context)
        .diskCachePolicy(CachePolicy.DISABLED)
        .memoryCache {
            MemoryCache.Builder()
                .maxSizePercent(context, 0.25)
                .build()
        }
        .components {
            add(VaultImageKeyer())
            add(VaultImageFetcherFactory(sessionProvider))
        }
        .build()
}

private class VaultImageKeyer : Keyer<VaultImageRequest> {
    override fun key(data: VaultImageRequest, options: Options): String {
        return "vault:${data.fileId}:${if (data.fullPreview) "full" else "thumb"}"
    }
}

private class VaultImageFetcherFactory(
    private val sessionProvider: () -> VaultSession?,
) : Fetcher.Factory<VaultImageRequest> {
    override fun create(
        data: VaultImageRequest,
        options: Options,
        imageLoader: ImageLoader,
    ): Fetcher {
        return Fetcher {
            val session = sessionProvider()
                ?: throw IllegalStateException("Vault is locked")
            val bytes = if (data.fullPreview) {
                session.readDisplayBytes(data.fileId)
            } else {
                session.readThumbnailBytes(data.fileId)
            }
            val buffer = Buffer().write(bytes)
            SourceFetchResult(
                source = ImageSource(source = buffer, fileSystem = FileSystem.SYSTEM),
                mimeType = "image/jpeg",
                dataSource = DataSource.MEMORY,
            )
        }
    }
}
