package com.securehttpscope.data

import android.content.Context
import android.content.SharedPreferences
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

/** User choices. The API key is stored encrypted when the device supports it. */
class Settings(context: Context) {
    private val plain: SharedPreferences =
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    private val secret: SharedPreferences = try {
        EncryptedSharedPreferences.create(
            context, "secrets",
            MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(),
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    } catch (_: Exception) {
        context.getSharedPreferences("secrets_fallback", Context.MODE_PRIVATE)
    }

    /** The user has read the privacy explanation and accepted monitoring. */
    var consentAccepted by plain.boolean("consent", false)

    /** Start protection automatically (app launch, boot, restart). Default on. */
    var autoProtect by plain.boolean("auto_protect", true)

    /** The user pressed Stop. Automatic start stays off until they press Start. */
    var userStopped by plain.boolean("user_stopped", false)

    /** Upload metadata to the user's own backend on a schedule. Default off. */
    var autoAnalyze by plain.boolean("auto_analyze", false)
    var autoAnalyzeMinutes by plain.int("auto_analyze_minutes", 15)

    var backendUrl: String
        get() = plain.getString("backend_url", "") ?: ""
        set(value) = plain.edit().putString("backend_url", value.trim()).apply()

    var apiKey: String
        get() = secret.getString("api_key", "") ?: ""
        set(value) = secret.edit().putString("api_key", value.trim()).apply()

    val backendConfigured get() = backendUrl.isNotBlank()
}

private fun SharedPreferences.boolean(key: String, default: Boolean) =
    object : kotlin.properties.ReadWriteProperty<Any?, Boolean> {
        override fun getValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>) = getBoolean(key, default)
        override fun setValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>, value: Boolean) =
            edit().putBoolean(key, value).apply()
    }

private fun SharedPreferences.int(key: String, default: Int) =
    object : kotlin.properties.ReadWriteProperty<Any?, Int> {
        override fun getValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>) = getInt(key, default)
        override fun setValue(thisRef: Any?, property: kotlin.reflect.KProperty<*>, value: Int) =
            edit().putInt(key, value).apply()
    }
