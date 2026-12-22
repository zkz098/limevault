package com.limevault.app.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore wrapper that seals the 32-byte Vault Master Key (VMK)
 * behind strong BiometricPrompt authentication (TEE / StrongBox).
 */
class BiometricKeystore(private val context: Context) {

    private val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    fun canUseBiometrics(): Boolean {
        val bm = BiometricManager.from(context)
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isEnrolled(): Boolean {
        return prefs.contains(KEY_WRAPPED_VMK) && prefs.contains(KEY_WRAPPED_IV)
    }

    fun clear() {
        prefs.edit().clear().apply()
        runCatching {
            val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }

    fun enrollVmk(
        activity: FragmentActivity,
        vmkBytes: ByteArray,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        runCatching {
            val secretKey = getOrCreateKey()
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("启用生物识别解锁")
                .setSubtitle("使用指纹或面容安全封装保管库主密钥")
                .setNegativeButtonText("取消")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        runCatching {
                            val authCipher = requireNotNull(result.cryptoObject?.cipher)
                            val encrypted = authCipher.doFinal(vmkBytes)
                            prefs.edit()
                                .putString(KEY_WRAPPED_VMK, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                                .putString(KEY_WRAPPED_IV, Base64.encodeToString(authCipher.iv, Base64.NO_WRAP))
                                .apply()
                            onSuccess()
                        }.onFailure { onError(it.message ?: "封装主密钥失败") }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                }
            )
            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
        }.onFailure { err ->
            if (err is KeyPermanentlyInvalidatedException) {
                clear()
                onError("系统生物识别信息已变更，密钥已重置，请重新启用")
            } else {
                onError(err.message ?: "初始化硬件密钥库失败")
            }
        }
    }

    fun unlockVmk(
        activity: FragmentActivity,
        onSuccess: (ByteArray) -> Unit,
        onError: (String) -> Unit,
    ) {
        val wrappedB64 = prefs.getString(KEY_WRAPPED_VMK, null)
        val ivB64 = prefs.getString(KEY_WRAPPED_IV, null)
        if (wrappedB64 == null || ivB64 == null) {
            onError("尚未启用生物识别解锁")
            return
        }

        runCatching {
            val secretKey = getOrCreateKey()
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("解锁 LimeVault")
                .setSubtitle("验证生物识别以解密保管库")
                .setNegativeButtonText("使用密码")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        runCatching {
                            val authCipher = requireNotNull(result.cryptoObject?.cipher)
                            val ciphertext = Base64.decode(wrappedB64, Base64.NO_WRAP)
                            val vmk = authCipher.doFinal(ciphertext)
                            onSuccess(vmk)
                        }.onFailure { onError(it.message ?: "解封主密钥失败") }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        onError(errString.toString())
                    }
                }
            )
            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
        }.onFailure { err ->
            if (err is KeyPermanentlyInvalidatedException) {
                clear()
                onError("系统生物识别已变更，请使用密码解锁后重新开启生物识别")
            } else {
                onError(err.message ?: "生物识别密钥已失效，请使用密码解锁")
            }
        }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)
            .build()

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        keyGen.init(spec)
        return keyGen.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "limevault_vmk_wrap_v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val PREFS_NAME = "vault_biometric_seal"
        private const val KEY_WRAPPED_VMK = "wrapped_vmk"
        private const val KEY_WRAPPED_IV = "wrapped_iv"
    }
}
