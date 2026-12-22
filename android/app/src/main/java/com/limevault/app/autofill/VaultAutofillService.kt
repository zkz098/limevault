package com.limevault.app.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import uniffi.vault_mobile_ffi.SecretEntryDto
import uniffi.vault_mobile_ffi.VaultSession

/**
 * Android system [AutofillService] backed by LimeVault's encrypted secrets table.
 *
 * - When the vault is unlocked in memory, matches credentials by web domain or Android
 *   package name and fills username, password, and live TOTP codes.
 * - When the vault is locked, returns an authentication prompt launching [VaultAutofillAuthActivity].
 * - Supports [onSaveRequest] to save newly submitted logins into the encrypted vault.
 */
class VaultAutofillService : AutofillService() {

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val fields = AutofillStructureParser.parse(structure)
        if (!fields.hasFillableFields() || fields.packageName == packageName) {
            callback.onSuccess(null)
            return
        }

        val session = VaultAutofillSessionStore.getSession()
        if (session == null) {
            callback.onSuccess(buildLockedResponse(fields))
            return
        }

        val response = buildUnlockedResponse(session, fields)
        callback.onSuccess(response)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val session = VaultAutofillSessionStore.getSession()
        if (session == null) {
            callback.onFailure("LimeVault is locked. Unlock the vault to save credentials.")
            return
        }
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onFailure("No form data available.")
            return
        }
        val fields = AutofillStructureParser.parse(structure)
        val password = fields.passwordValue.orEmpty()
        if (password.isBlank()) {
            callback.onFailure("No password detected to save.")
            return
        }

        val trustedDomain = TrustedBrowserVerifier.verifiedWebDomain(fields)
        val url = trustedDomain?.let {
            val scheme = fields.webScheme?.lowercase()?.takeIf { s -> s == "http" || s == "https" } ?: "https"
            "$scheme://$it"
        } ?: "androidapp://${fields.packageName}"
        val title = trustedDomain ?: fields.packageName.substringAfterLast('.')
        runCatching {
            session.upsertSecret(
                id = null,
                kind = "login",
                title = title,
                username = fields.usernameValue.orEmpty(),
                password = password,
                urls = listOf(url),
                totpInput = null,
                recoveryCodes = emptyList(),
                notes = "",
                tags = listOf("autofill"),
                favorite = false,
            )
        }.onSuccess {
            callback.onSuccess()
        }.onFailure { err ->
            callback.onFailure(err.message ?: "Failed to save credential")
        }
    }

    @Suppress("DEPRECATION")
    private fun buildLockedResponse(fields: ParsedAutofillFields): FillResponse? {
        val anchor = fields.primaryAnchorId() ?: return null
        val trustedDomain = TrustedBrowserVerifier.verifiedWebDomain(fields)
        val authIntent = Intent(this, VaultAutofillAuthActivity::class.java).apply {
            putExtra(VaultAutofillAuthActivity.EXTRA_PACKAGE_NAME, fields.packageName)
            putExtra(VaultAutofillAuthActivity.EXTRA_WEB_DOMAIN, trustedDomain)
        }
        val pending = PendingIntent.getActivity(
            this,
            1001,
            authIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE,
        )
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Unlock LimeVault to Autofill")
        }
        return FillResponse.Builder()
            .setAuthentication(arrayOf(anchor), pending.intentSender, presentation)
            .build()
    }

    @Suppress("DEPRECATION")
    private fun buildUnlockedResponse(
        session: VaultSession,
        fields: ParsedAutofillFields,
    ): FillResponse? {
        val trustedDomain = TrustedBrowserVerifier.verifiedWebDomain(fields)
        val matches = runCatching {
            session.matchAndroidAutofill(fields.packageName, trustedDomain)
        }.getOrDefault(emptyList())

        val builder = FillResponse.Builder()
        var addedDatasets = 0
        for (entry in matches) {
            val dataset = buildDataset(session, entry, fields) ?: continue
            builder.addDataset(dataset)
            addedDatasets++
        }

        val saveIds = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
        if (saveIds.isNotEmpty()) {
            val saveType = when {
                fields.usernameId != null && fields.passwordId != null ->
                    SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
                fields.passwordId != null -> SaveInfo.SAVE_DATA_TYPE_PASSWORD
                else -> SaveInfo.SAVE_DATA_TYPE_USERNAME
            }
            builder.setSaveInfo(SaveInfo.Builder(saveType, saveIds).build())
        }

        return if (addedDatasets > 0 || saveIds.isNotEmpty()) builder.build() else null
    }

    @Suppress("DEPRECATION")
    private fun buildDataset(
        session: VaultSession,
        entry: SecretEntryDto,
        fields: ParsedAutofillFields,
    ): Dataset? {
        val label = if (entry.username.isNotBlank()) {
            "${entry.title} (${entry.username})"
        } else {
            entry.title
        }
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, label)
        }
        val ds = Dataset.Builder(presentation)
        var hasValue = false

        fields.usernameId?.let { id ->
            if (entry.username.isNotBlank()) {
                ds.setValue(id, AutofillValue.forText(entry.username), presentation)
                hasValue = true
            }
        }
        fields.passwordId?.let { id ->
            if (entry.password.isNotBlank()) {
                ds.setValue(id, AutofillValue.forText(entry.password), presentation)
                hasValue = true
            }
        }
        fields.otpId?.let { id ->
            if (entry.totpUri != null) {
                val totp = runCatching { session.generateTotpForSecret(entry.id) }.getOrNull()
                if (totp != null) {
                    ds.setValue(id, AutofillValue.forText(totp.code), presentation)
                    hasValue = true
                }
            }
        }

        return if (hasValue) ds.build() else null
    }
}

private object TrustedBrowserVerifier {
    private val TRUSTED_BROWSER_PACKAGES = setOf(
        "com.android.chrome",
        "com.chrome.beta",
        "com.chrome.dev",
        "com.chrome.canary",
        "org.chromium.chrome",
        "com.microsoft.emmx",
        "org.mozilla.firefox",
        "org.mozilla.firefox_beta",
        "org.mozilla.fenix",
        "com.brave.browser",
        "com.sec.android.app.sbrowser",
        "com.opera.browser",
        "com.vivaldi.browser",
        "com.duckduckgo.mobile.android",
        "org.bromite.bromite",
        "app.vanadium.browser",
    )

    fun verifiedWebDomain(fields: ParsedAutofillFields): String? {
        val domain = fields.webDomain?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        if (!TRUSTED_BROWSER_PACKAGES.contains(fields.packageName)) {
            return null
        }
        val scheme = fields.webScheme?.lowercase()
        val isLoopback = domain.equals("localhost", ignoreCase = true) ||
            domain == "127.0.0.1" ||
            domain == "[::1]"
        return when (scheme) {
            null, "https" -> domain
            "http" -> if (isLoopback) domain else null
            else -> null
        }
    }
}
