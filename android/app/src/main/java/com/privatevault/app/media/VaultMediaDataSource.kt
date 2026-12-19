package com.privatevault.app.media

import android.net.Uri
import androidx.annotation.OptIn
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import uniffi.vault_mobile_ffi.FileStreamReader
import uniffi.vault_mobile_ffi.VaultSession
import java.io.IOException

/**
 * Custom Media3 `DataSource` backed directly by Rust's stateful `FileStreamReader`.
 *
 * Eliminates the `127.0.0.1` loopback HTTP server completely: zero network ports are opened,
 * zero plaintext touches flash storage, and O(1) seek/sequential reads hit Rust's zeroizing
 * chunk LRU cache directly over UniFFI.
 */
@OptIn(UnstableApi::class)
class VaultMediaDataSource(
    private val session: VaultSession,
    private val fileId: String,
) : BaseDataSource(/* isNetwork = */ false) {

    private var reader: FileStreamReader? = null
    private var currentUri: Uri? = null
    private var position: Long = 0L
    private var bytesRemaining: Long = 0L
    private var opened: Boolean = false

    override fun open(dataSpec: DataSpec): Long {
        transferInitializing(dataSpec)
        currentUri = dataSpec.uri
        val streamReader = try {
            session.openFileReader(fileId)
        } catch (e: Exception) {
            throw IOException("Failed to open encrypted stream for $fileId", e)
        }
        reader = streamReader

        val totalSize = streamReader.plainSize().toLong()
        if (dataSpec.position > totalSize) {
            close()
            throw IOException("Seek offset ${dataSpec.position} beyond EOF $totalSize")
        }

        position = dataSpec.position
        val available = totalSize - position
        bytesRemaining = if (dataSpec.length != C.LENGTH_UNSET.toLong()) {
            minOf(dataSpec.length, available)
        } else {
            available
        }

        opened = true
        transferStarted(dataSpec)
        return bytesRemaining
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (bytesRemaining == 0L) return C.RESULT_END_OF_INPUT
        val activeReader = reader ?: throw IOException("DataSource not opened")

        val toRead = minOf(length.toLong(), bytesRemaining).toInt()
        val chunk = try {
            activeReader.readAt(position.toULong(), toRead.toUInt())
        } catch (e: Exception) {
            throw IOException("Failed to decrypt chunk at offset $position", e)
        }
        if (chunk.isEmpty()) return C.RESULT_END_OF_INPUT

        val copied = minOf(chunk.size, toRead)
        System.arraycopy(chunk, 0, buffer, offset, copied)
        position += copied
        bytesRemaining -= copied
        bytesTransferred(copied)
        return copied
    }

    override fun getUri(): Uri? = currentUri

    override fun close() {
        currentUri = null
        reader?.close()
        reader = null
        if (opened) {
            opened = false
            transferEnded()
        }
    }

    class Factory(
        private val session: VaultSession,
        private val fileId: String,
    ) : DataSource.Factory {
        override fun createDataSource(): DataSource = VaultMediaDataSource(session, fileId)
    }

    companion object {
        fun buildUri(fileId: String): Uri = Uri.parse("vault://media/$fileId")
    }
}
