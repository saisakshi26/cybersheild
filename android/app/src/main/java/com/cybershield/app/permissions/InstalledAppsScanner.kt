package com.cybershield.app.permissions

import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings

data class SensitivePermissionInfo(
    val permission: String,
    val label: String,
    val riskReason: String,
    val isGranted: Boolean,
    val severity: String
)

data class InstalledAppAudit(
    val appName: String,
    val packageName: String,
    val allDeclaredPermissions: List<String>,
    val sensitivePermissions: List<SensitivePermissionInfo>,
    val highRiskCount: Int,
    val grantedSensitiveCount: Int
)

object InstalledAppsScanner {

    private val SENSITIVE_RULES = mapOf(
        "android.permission.CAMERA" to Triple(
            "Camera",
            "high",
            "Allows the app to capture photos and video using your device camera."
        ),
        "android.permission.RECORD_AUDIO" to Triple(
            "Microphone",
            "high",
            "Allows the app to record audio through the microphone."
        ),
        "android.permission.ACCESS_FINE_LOCATION" to Triple(
            "Precise Location",
            "high",
            "Exposes your exact GPS coordinates; prefer approximate location when possible."
        ),
        "android.permission.ACCESS_COARSE_LOCATION" to Triple(
            "Approximate Location",
            "medium",
            "Exposes your general area; revoke if the app does not need location features."
        ),
        "android.permission.READ_CONTACTS" to Triple(
            "Read Contacts",
            "high",
            "Allows reading names, phone numbers, and emails stored in your contacts."
        ),
        "android.permission.READ_SMS" to Triple(
            "Read SMS",
            "high",
            "Allows reading incoming text messages, including sensitive OTP verification codes."
        ),
        "android.permission.SEND_SMS" to Triple(
            "Send SMS",
            "high",
            "Allows sending text messages that could incur charges or send spam."
        ),
        "android.permission.READ_CALL_LOG" to Triple(
            "Call History",
            "high",
            "Allows reading who you called and when."
        ),
        "android.permission.MANAGE_EXTERNAL_STORAGE" to Triple(
            "All Files Access",
            "high",
            "Grants broad read/write access across shared device storage."
        ),
        "android.permission.READ_EXTERNAL_STORAGE" to Triple(
            "Read Storage",
            "medium",
            "Allows reading shared media and files on supported Android versions."
        ),
        "android.permission.REQUEST_INSTALL_PACKAGES" to Triple(
            "Install Other Apps",
            "high",
            "Allows requesting installation of APK packages outside the Play Store."
        ),
        "android.permission.BIND_ACCESSIBILITY_SERVICE" to Triple(
            "Accessibility Service",
            "high",
            "Can observe screen content and perform actions if enabled in Accessibility settings."
        )
    )

    fun scanVisibleUserApps(context: Context): List<InstalledAppAudit> {
        val pm = context.packageManager
        val packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS)

        return packages
            .filter { pkg ->
                val appInfo = pkg.applicationInfo ?: return@filter false
                (appInfo.flags and ApplicationInfo.FLAG_SYSTEM) == 0 &&
                    pkg.packageName != context.packageName
            }
            .map { pkg -> buildAuditForPackage(pm, pkg) }
            .sortedByDescending { it.highRiskCount * 10 + it.grantedSensitiveCount }
    }

    private fun buildAuditForPackage(pm: PackageManager, pkg: PackageInfo): InstalledAppAudit {
        val appName = pkg.applicationInfo?.loadLabel(pm)?.toString() ?: pkg.packageName
        val requested = pkg.requestedPermissions?.toList().orEmpty()
        val flags = pkg.requestedPermissionsFlags

        val sensitive = mutableListOf<SensitivePermissionInfo>()
        requested.forEachIndexed { index, perm ->
            val rule = SENSITIVE_RULES[perm] ?: return@forEachIndexed
            val granted = flags != null &&
                index < flags.size &&
                (flags[index] and PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0

            sensitive.add(
                SensitivePermissionInfo(
                    permission = perm,
                    label = rule.first,
                    severity = rule.second,
                    riskReason = rule.third,
                    isGranted = granted
                )
            )
        }

        return InstalledAppAudit(
            appName = appName,
            packageName = pkg.packageName,
            allDeclaredPermissions = requested,
            sensitivePermissions = sensitive,
            highRiskCount = sensitive.count { it.severity == "high" },
            grantedSensitiveCount = sensitive.count { it.isGranted }
        )
    }

    fun openAppPermissionSettings(context: Context, packageName: String) {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.fromParts("package", packageName, null)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }
}
