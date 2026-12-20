package com.privatevault.app.autofill

import uniffi.vault_mobile_ffi.VaultSession
import java.util.concurrent.atomic.AtomicReference

/**
 * In-memory bridge sharing the active unlocked [VaultSession] with [VaultAutofillService].
 * Automatically cleared whenever the vault locks; never persists secrets to disk.
 */
object VaultAutofillSessionStore {
    private val activeSession = AtomicReference<VaultSession?>(null)

    fun setSession(session: VaultSession?) {
        activeSession.set(session)
    }

    fun getSession(): VaultSession? = activeSession.get()

    fun clear() {
        activeSession.set(null)
    }
}
