package com.privatevault.app.autofill

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import androidx.fragment.app.FragmentActivity
import com.privatevault.app.MainActivity

/**
 * Trampoline activity invoked by Android's Autofill framework when the user taps
 * "Unlock Private Vault to Autofill" while the vault is locked.
 * Opens [MainActivity] so the user can authenticate with Master Password or Biometrics.
 */
class VaultAutofillAuthActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val launch = Intent(this, MainActivity::class.java).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        startActivity(launch)
        setResult(Activity.RESULT_CANCELED)
        finish()
    }

    companion object {
        const val EXTRA_PACKAGE_NAME = "pv_autofill_pkg"
        const val EXTRA_WEB_DOMAIN = "pv_autofill_domain"
    }
}
