package com.limevault.app.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId

data class ParsedAutofillFields(
    val packageName: String,
    val webDomain: String?,
    val webScheme: String?,
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val otpId: AutofillId?,
    val usernameValue: String?,
    val passwordValue: String?,
) {
    fun hasFillableFields(): Boolean =
        usernameId != null || passwordId != null || otpId != null

    fun primaryAnchorId(): AutofillId? = usernameId ?: passwordId ?: otpId
}

/**
 * Traverses an Android [AssistStructure] view hierarchy to locate username, password,
 * and one-time-code (TOTP) fields along with the target web domain or app package name.
 */
object AutofillStructureParser {
    fun parse(structure: AssistStructure): ParsedAutofillFields {
        val pkg = structure.activityComponent?.packageName.orEmpty()
        val acc = FieldAccumulator()
        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode ?: continue
            traverse(root, acc)
        }
        return ParsedAutofillFields(
            packageName = pkg,
            webDomain = acc.webDomain,
            webScheme = acc.webScheme,
            usernameId = acc.usernameId,
            passwordId = acc.passwordId,
            otpId = acc.otpId,
            usernameValue = acc.usernameValue,
            passwordValue = acc.passwordValue,
        )
    }

    private class FieldAccumulator {
        var webDomain: String? = null
        var webScheme: String? = null
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var otpId: AutofillId? = null
        var usernameValue: String? = null
        var passwordValue: String? = null
    }

    private fun traverse(node: AssistStructure.ViewNode, acc: FieldAccumulator) {
        if (node.visibility != View.VISIBLE) {
            return
        }
        if (acc.webDomain == null && !node.webDomain.isNullOrBlank()) {
            acc.webDomain = node.webDomain
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                acc.webScheme = node.webScheme
            }
        }
        val autofillId = node.autofillId
        if (autofillId != null && node.autofillType != View.AUTOFILL_TYPE_NONE) {
            classifyNode(node, autofillId, acc)
        }
        for (i in 0 until node.childCount) {
            traverse(node.getChildAt(i), acc)
        }
    }

    private fun classifyNode(
        node: AssistStructure.ViewNode,
        id: AutofillId,
        acc: FieldAccumulator,
    ) {
        val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
        val meta = buildString {
            append(node.idEntry.orEmpty().lowercase())
            append(' ')
            append(node.hint.orEmpty().lowercase())
        }
        val textVal = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()

        if (hints.any { it.contains("password") } || isPasswordInputType(node.inputType)) {
            if (acc.passwordId == null) {
                acc.passwordId = id
                acc.passwordValue = textVal
            }
            return
        }
        if (hints.any { it.contains("otp") || it.contains("smsotp") } ||
            OTP_REGEX.containsMatchIn(meta)
        ) {
            if (acc.otpId == null) {
                acc.otpId = id
            }
            return
        }
        if (hints.any { it.contains("username") || it.contains("email") } ||
            USERNAME_REGEX.containsMatchIn(meta)
        ) {
            if (acc.usernameId == null) {
                acc.usernameId = id
                acc.usernameValue = textVal
            }
        }
    }

    private fun isPasswordInputType(inputType: Int): Boolean {
        val cls = inputType and InputType.TYPE_MASK_CLASS
        val variation = inputType and InputType.TYPE_MASK_VARIATION
        return (cls == InputType.TYPE_CLASS_TEXT && (
            variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
            )) || (cls == InputType.TYPE_CLASS_NUMBER &&
            variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)
    }

    private val USERNAME_REGEX = Regex("(user|email|login|account|phone)")
    private val OTP_REGEX = Regex("(totp|otp|2fa|mfa|one.?time|verify.?code)")
}
