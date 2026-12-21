package com.cybershield.app.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.FormBody
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MultipartBody
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class PermissionFindingDto(
    val permission: String,
    val name: String,
    val severity: String,
    val description: String,
    val recommendation: String
)

data class PermissionAnalysisDto(
    val scanId: Int,
    val appName: String?,
    val packageName: String?,
    val totalPermissions: Int,
    val highCount: Int,
    val mediumCount: Int,
    val lowCount: Int,
    val unknownCount: Int,
    val findings: List<PermissionFindingDto>
)

data class ScanHistoryItemDto(
    val id: Int,
    val scanType: String,
    val target: String,
    val status: String,
    val createdAt: String
)

class CyberShieldApi(private val baseUrlProvider: () -> String) {
    private val client = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .build()

    private fun baseUrl(): String = baseUrlProvider().trimEnd('/')

    suspend fun loginForToken(email: String, password: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val body = FormBody.Builder()
                .add("username", email.trim())
                .add("password", password)
                .build()

            val request = Request.Builder()
                .url("${baseUrl()}/api/auth/token")
                .post(body)
                .build()

            client.newCall(request).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                val json = JSONObject(raw.ifBlank { "{}" })
                if (!response.isSuccessful) {
                    throw IllegalStateException(json.optString("detail", "Login failed (${response.code})."))
                }
                json.getString("access_token")
            }
        }
    }

    suspend fun getCurrentUsername(token: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val request = Request.Builder()
                .url("${baseUrl()}/api/auth/me")
                .header("Authorization", "Bearer $token")
                .get()
                .build()

            client.newCall(request).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                if (!response.isSuccessful) {
                    throw IllegalStateException("Session expired (${response.code}).")
                }
                JSONObject(raw).optString("username", "Signed In")
            }
        }
    }

    suspend fun analyzePermissions(
        token: String,
        permissions: List<String>
    ): Result<PermissionAnalysisDto> = withContext(Dispatchers.IO) {
        runCatching {
            val payload = JSONObject().apply {
                put("source", "android_apk")
                put("permissions", JSONArray(permissions))
            }

            val request = Request.Builder()
                .url("${baseUrl()}/api/permissions/scan")
                .header("Authorization", "Bearer $token")
                .post(payload.toString().toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(request).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                val json = JSONObject(raw.ifBlank { "{}" })
                if (!response.isSuccessful) {
                    throw IllegalStateException(json.optString("detail", "Permission scan failed."))
                }
                parsePermissionResponse(json)
            }
        }
    }

    suspend fun uploadApkForScan(
        token: String,
        filename: String,
        bytes: ByteArray
    ): Result<PermissionAnalysisDto> = withContext(Dispatchers.IO) {
        runCatching {
            val multipart = MultipartBody.Builder()
                .setType(MultipartBody.FORM)
                .addFormDataPart(
                    "file",
                    filename,
                    bytes.toRequestBody("application/vnd.android.package-archive".toMediaType())
                )
                .build()

            val request = Request.Builder()
                .url("${baseUrl()}/api/permissions/scan-apk")
                .header("Authorization", "Bearer $token")
                .post(multipart)
                .build()

            client.newCall(request).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                val json = JSONObject(raw.ifBlank { "{}" })
                if (!response.isSuccessful) {
                    throw IllegalStateException(json.optString("detail", "APK analysis failed."))
                }
                parsePermissionResponse(json)
            }
        }
    }

    suspend fun getScanHistory(token: String): Result<List<ScanHistoryItemDto>> = withContext(Dispatchers.IO) {
        runCatching {
            val request = Request.Builder()
                .url("${baseUrl()}/api/scans/")
                .header("Authorization", "Bearer $token")
                .get()
                .build()

            client.newCall(request).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                if (!response.isSuccessful) {
                    throw IllegalStateException("Could not load reports (${response.code}).")
                }
                val arr = JSONArray(raw)
                buildList {
                    for (i in 0 until arr.length()) {
                        val obj = arr.getJSONObject(i)
                        add(
                            ScanHistoryItemDto(
                                id = obj.getInt("id"),
                                scanType = obj.optString("scan_type"),
                                target = obj.optString("target"),
                                status = obj.optString("status"),
                                createdAt = obj.optString("created_at")
                            )
                        )
                    }
                }
            }
        }
    }

    private fun parsePermissionResponse(json: JSONObject): PermissionAnalysisDto {
        val result = json.getJSONObject("result")
        val counts = result.getJSONObject("risk_counts")
        val findingsArr = result.optJSONArray("findings") ?: JSONArray()

        val findings = buildList {
            for (i in 0 until findingsArr.length()) {
                val item = findingsArr.getJSONObject(i)
                add(
                    PermissionFindingDto(
                        permission = item.optString("permission"),
                        name = item.optString("name"),
                        severity = item.optString("severity"),
                        description = item.optString("description"),
                        recommendation = item.optString("recommendation")
                    )
                )
            }
        }

        return PermissionAnalysisDto(
            scanId = json.optInt("scan_id", 0),
            appName = result.optString("app_name").takeIf { it.isNotBlank() },
            packageName = result.optString("package_name").takeIf { it.isNotBlank() },
            totalPermissions = result.optInt("total_permissions", findings.size),
            highCount = counts.optInt("high", 0),
            mediumCount = counts.optInt("medium", 0),
            lowCount = counts.optInt("low", 0),
            unknownCount = counts.optInt("unknown", 0),
            findings = findings
        )
    }
}
