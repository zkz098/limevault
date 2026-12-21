-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-dontwarn java.awt.**
-keep class uniffi.vault_mobile_ffi.** { *; }
-keep, includedescriptorclasses class org.rustls.platformverifier.** { *; }
-keepclassmembers class com.limevault.app.LimeVaultApplication {
    native <methods>;
}
