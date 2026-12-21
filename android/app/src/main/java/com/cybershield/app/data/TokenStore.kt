package com.cybershield.app.data

import android.content.Context

class TokenStore(context: Context) {
    private val prefs = context.getSharedPreferences("cybershield_prefs", Context.MODE_PRIVATE)

    var accessToken: String?
        get() = prefs.getString("access_token", null)
        set(value) {
            prefs.edit().putString("access_token", value).apply()
        }

    var apiBaseUrl: String
        get() = prefs.getString("api_base_url", DEFAULT_API_BASE) ?: DEFAULT_API_BASE
        set(value) {
            prefs.edit().putString("api_base_url", value.trimEnd('/')).apply()
        }

    fun clearToken() {
        prefs.edit().remove("access_token").apply()
    }

    companion object {
        // Android emulator routes host machine localhost to 10.0.2.2
        const val DEFAULT_API_BASE = "http://10.0.2.2:8000"
    }
}
