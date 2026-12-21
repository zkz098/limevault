package com.limevault.app

import android.app.Application
import android.content.Context

class LimeVaultApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        System.loadLibrary("vault_mobile_ffi")
        initTlsVerifier(applicationContext)
    }

    private external fun initTlsVerifier(context: Context)
}
