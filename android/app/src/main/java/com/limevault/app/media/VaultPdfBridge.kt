package com.limevault.app.media

import android.content.Context
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.system.ErrnoException
import android.system.OsConstants
import uniffi.vault_mobile_ffi.FileStreamReader
import uniffi.vault_mobile_ffi.VaultSession
import java.io.Closeable

/**
 * Zero-disk-plaintext ProxyFileDescriptor bridge for Android's native `PdfRenderer`.
 * Backed by a stateful `FileStreamReader` so sequential/random PDF page reads hit Rust's
 * zeroizing chunk LRU cache directly.
 */
class VaultPdfProxy(
    val pfd: ParcelFileDescriptor,
    private val reader: FileStreamReader,
    private val handlerThread: HandlerThread,
) : Closeable {
    override fun close() {
        runCatching { pfd.close() }
        runCatching { reader.close() }
        handlerThread.quitSafely()
    }

    companion object {
        fun open(
            context: Context,
            session: VaultSession,
            fileId: String,
        ): VaultPdfProxy {
            val storageManager = context.getSystemService(StorageManager::class.java)
            val streamReader = session.openFileReader(fileId)
            val plainSize = streamReader.plainSize().toLong()
            val thread = HandlerThread("VaultPdfProxy").apply { start() }
            val handler = Handler(thread.looper)

            try {
                val callback = object : ProxyFileDescriptorCallback() {
                    override fun onGetSize(): Long = plainSize

                    override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
                        if (offset >= plainSize || size <= 0) return 0
                        return try {
                            val chunk = streamReader.readAt(
                                offset = offset.toULong(),
                                length = size.toUInt(),
                            )
                            val count = minOf(chunk.size, size)
                            System.arraycopy(chunk, 0, data, 0, count)
                            count
                        } catch (_: Exception) {
                            throw ErrnoException("onRead", OsConstants.EIO)
                        }
                    }

                    override fun onRelease() {
                        runCatching { streamReader.close() }
                    }
                }

                val pfd = storageManager.openProxyFileDescriptor(
                    ParcelFileDescriptor.MODE_READ_ONLY,
                    callback,
                    handler,
                )
                return VaultPdfProxy(pfd, streamReader, thread)
            } catch (t: Throwable) {
                runCatching { streamReader.close() }
                thread.quitSafely()
                throw t
            }
        }
    }
}
