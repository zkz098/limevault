//! Android JNI bridge for initializing `rustls-platform-verifier`.

use jni::EnvUnowned;
use jni::errors::ThrowRuntimeExAndDefault;
use jni::jni_mangle;
use jni::objects::JObject;

/// Initialize `rustls-platform-verifier` with the Android `Application` context.
///
/// Exported as `Java_com_limevault_app_LimeVaultApplication_initTlsVerifier`.
/// Safe to call once in `Application.onCreate()`; subsequent calls are no-ops.
#[jni_mangle("com.limevault.app.LimeVaultApplication")]
pub fn init_tls_verifier<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _this: JObject<'caller>,
    context: JObject<'caller>,
) {
    unowned_env
        .with_env(|env| rustls_platform_verifier::android::init_with_env(env, context))
        .resolve::<ThrowRuntimeExAndDefault>();
}
