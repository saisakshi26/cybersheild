
PERMISSION_DETAILS = {
    # Android permissions
    "android.permission.CAMERA": {
        "name": "Camera",
        "severity": "high",
        "description": "Allows an app to access the device camera.",
        "recommendation": "Allow camera access only when the app genuinely needs it."
    },
    "android.permission.RECORD_AUDIO": {
        "name": "Microphone",
        "severity": "high",
        "description": "Allows an app to record audio using the microphone.",
        "recommendation": "Review microphone access and revoke it when unnecessary."
    },
    "android.permission.ACCESS_FINE_LOCATION": {
        "name": "Precise location",
        "severity": "high",
        "description": "Allows an app to access precise device location.",
        "recommendation": "Prefer approximate location or allow access only while using the app."
    },
    "android.permission.ACCESS_COARSE_LOCATION": {
        "name": "Approximate location",
        "severity": "medium",
        "description": "Allows an app to access approximate device location.",
        "recommendation": "Check whether location access is necessary for the app."
    },
    "android.permission.READ_CONTACTS": {
        "name": "Read contacts",
        "severity": "high",
        "description": "Allows an app to read contacts stored on the device.",
        "recommendation": "Revoke access if contact information is not essential."
    },
    "android.permission.READ_SMS": {
        "name": "Read SMS",
        "severity": "high",
        "description": "Allows an app to read SMS messages.",
        "recommendation": "Grant SMS access only to trusted apps that require it."
    },
    "android.permission.SEND_SMS": {
        "name": "Send SMS",
        "severity": "high",
        "description": "Allows an app to send SMS messages.",
        "recommendation": "Review whether the app genuinely needs to send messages."
    },
    "android.permission.READ_CALL_LOG": {
        "name": "Read call history",
        "severity": "high",
        "description": "Allows an app to access the device call history.",
        "recommendation": "Avoid granting call history access without a clear need."
    },
    "android.permission.READ_EXTERNAL_STORAGE": {
        "name": "Read external storage",
        "severity": "medium",
        "description": "Allows access to shared external storage on supported Android versions.",
        "recommendation": "Prefer the Android file picker or limited media access."
    },
    "android.permission.MANAGE_EXTERNAL_STORAGE": {
        "name": "Manage all files",
        "severity": "high",
        "description": "Allows broad access to shared files and storage.",
        "recommendation": "Avoid broad file access unless it is essential."
    },
    "android.permission.INTERNET": {
        "name": "Internet access",
        "severity": "info",
        "description": "Allows an app to access the internet.",
        "recommendation": "Expected for many apps, but review the app's network behavior."
    },
    "android.permission.RECEIVE_BOOT_COMPLETED": {
        "name": "Run after device startup",
        "severity": "medium",
        "description": "Allows an app to receive a notification when the device starts.",
        "recommendation": "Check whether background startup is necessary."
    },

    # Browser permissions
    "camera": {
        "name": "Camera",
        "severity": "high",
        "description": "Allows a website to access the browser camera.",
        "recommendation": "Allow camera access only for trusted websites when needed."
    },
    "microphone": {
        "name": "Microphone",
        "severity": "high",
        "description": "Allows a website to access the browser microphone.",
        "recommendation": "Revoke microphone access from websites that do not need it."
    },
    "geolocation": {
        "name": "Location",
        "severity": "high",
        "description": "Allows a website to request your location.",
        "recommendation": "Limit location access to trusted websites."
    },
    "notifications": {
        "name": "Notifications",
        "severity": "low",
        "description": "Allows a website to send browser notifications.",
        "recommendation": "Disable unwanted notifications to reduce spam and distractions."
    },
    "clipboard-read": {
        "name": "Read clipboard",
        "severity": "medium",
        "description": "Allows a website to read clipboard contents when permitted by the browser.",
        "recommendation": "Grant clipboard access only when required for a trusted feature."
    },
    "clipboard-write": {
        "name": "Write clipboard",
        "severity": "low",
        "description": "Allows a website to write content to the clipboard.",
        "recommendation": "Review clipboard access when a website behaves unexpectedly."
    },
    
    "android.permission.ACCESS_NETWORK_STATE": {
        "name": "Network state",
        "severity": "info",
        "description": "Allows the app to check network connectivity.",
        "recommendation": "This is common in apps that need internet connectivity."
    },
    "android.permission.ACCESS_WIFI_STATE": {
        "name": "Wi-Fi state",
        "severity": "info",
        "description": "Allows the app to access information about Wi-Fi connections.",
        "recommendation": "Check whether Wi-Fi information is relevant to the app's features."
    },
    "android.permission.ACCESS_LOCAL_NETWORK": {
        "name": "Local network access",
        "severity": "medium",
        "description": "Allows access to devices and services on the local network.",
        "recommendation": "Review whether local network discovery is necessary."
    },
    "android.permission.BLUETOOTH": {
        "name": "Bluetooth access",
        "severity": "low",
        "description": "Allows Bluetooth communication on supported Android versions.",
        "recommendation": "Check whether Bluetooth functionality is expected."
    },
    "android.permission.BLUETOOTH_ADMIN": {
        "name": "Bluetooth administration",
        "severity": "medium",
        "description": "Allows management of Bluetooth settings on older Android versions.",
        "recommendation": "Review whether Bluetooth management is necessary."
    },
    "android.permission.BLUETOOTH_ADVERTISE": {
        "name": "Bluetooth advertising",
        "severity": "medium",
        "description": "Allows the app to advertise its presence to nearby Bluetooth devices.",
        "recommendation": "Allow only when nearby-device advertising is part of the app's functionality."
    },
    "android.permission.BLUETOOTH_CONNECT": {
        "name": "Bluetooth connection",
        "severity": "medium",
        "description": "Allows communication with paired Bluetooth devices.",
        "recommendation": "Check whether connected-device access is required."
    },
    "android.permission.BLUETOOTH_SCAN": {
        "name": "Bluetooth scanning",
        "severity": "medium",
        "description": "Allows discovery of nearby Bluetooth devices.",
        "recommendation": "Review whether nearby-device discovery is necessary."
    },
    "android.permission.CHANGE_NETWORK_STATE": {
        "name": "Change network state",
        "severity": "low",
        "description": "Allows the app to modify network connectivity state.",
        "recommendation": "Check whether network management is part of the app's purpose."
    },
    "android.permission.CHANGE_WIFI_STATE": {
        "name": "Change Wi-Fi state",
        "severity": "medium",
        "description": "Allows the app to modify Wi-Fi connectivity settings.",
        "recommendation": "Review whether Wi-Fi control is necessary."
    },
    "android.permission.CHANGE_WIFI_MULTICAST_STATE": {
        "name": "Wi-Fi multicast",
        "severity": "low",
        "description": "Allows the app to use Wi-Fi multicast functionality.",
        "recommendation": "Check whether local network discovery or multicast is expected."
    },
    "android.permission.FOREGROUND_SERVICE": {
        "name": "Foreground service",
        "severity": "low",
        "description": "Allows the app to use foreground services for ongoing tasks.",
        "recommendation": "Review whether persistent background tasks are necessary."
    },
    "android.permission.FOREGROUND_SERVICE_CONNECTED_DEVICE": {
        "name": "Connected device service",
        "severity": "low",
        "description": "Allows a foreground service to support connected-device tasks.",
        "recommendation": "Check whether connected-device functionality is expected."
    },
    "android.permission.FOREGROUND_SERVICE_DATA_SYNC": {
        "name": "Data synchronization service",
        "severity": "low",
        "description": "Allows a foreground service to perform data synchronization.",
        "recommendation": "Review whether ongoing synchronization is necessary."
    },
    "android.permission.POST_NOTIFICATIONS": {
        "name": "Notifications",
        "severity": "low",
        "description": "Allows the app to request permission to send notifications.",
        "recommendation": "Disable notifications if they are unnecessary or unwanted."
    },
    "android.permission.QUERY_ALL_PACKAGES": {
        "name": "Installed app visibility",
        "severity": "medium",
        "description": "Allows broad visibility into installed applications.",
        "recommendation": "Check whether broad app visibility is essential to the app's purpose."
    },
    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "name": "Install other applications",
        "severity": "high",
        "description": "Allows the app to request installation of other application packages.",
        "recommendation": "Only allow this capability for trusted apps with a clear installation-related purpose."
    },
    "android.permission.REQUEST_DELETE_PACKAGES": {
        "name": "Request app deletion",
        "severity": "medium",
        "description": "Allows the app to request deletion of application packages.",
        "recommendation": "Check whether app-management functionality is expected."
    },
    "android.permission.WRITE_SETTINGS": {
        "name": "Modify system settings",
        "severity": "high",
        "description": "Allows an app to request permission to modify certain system settings.",
        "recommendation": "Review which settings the app needs to change."
    },
    "android.permission.WAKE_LOCK": {
        "name": "Keep device awake",
        "severity": "low",
        "description": "Allows the app to prevent the device from entering sleep in certain situations.",
        "recommendation": "Check whether continuous background operation is necessary."
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "name": "Write external storage",
        "severity": "medium",
        "description": "Allows writing to shared external storage on supported Android versions.",
        "recommendation": "Prefer scoped storage and user-selected file access."
    },
    "android.permission.ENFORCE_UPDATE_OWNERSHIP": {
        "name": "Update ownership",
        "severity": "unknown",
        "description": "A specialized Android package-management permission.",
        "recommendation": "Review its platform-specific purpose and whether the app legitimately requires it."
    },
    "android.permission.UPDATE_PACKAGES_WITHOUT_USER_ACTION": {
        "name": "Update packages",
        "severity": "medium",
        "description": "Relates to updating packages without requiring the usual user action in eligible situations.",
        "recommendation": "Review whether the app has a legitimate package-update role."
    }

}


VALID_SOURCES = {"android_apk", "browser"}


def analyze_permissions(source: str, permissions: list[str]) -> dict:
    if source not in VALID_SOURCES:
        return {
            "success": False,
            "error": "Source must be android_apk or browser."
        }

    if len(permissions) > 200:
        return {
            "success": False,
            "error": "A maximum of 200 permissions can be analyzed."
        }

    findings = []
    seen = set()

    for permission in permissions:
        if not isinstance(permission, str):
            continue

        permission = permission.strip()

        if not permission or permission in seen:
            continue

        seen.add(permission)

        details = PERMISSION_DETAILS.get(permission)

        if details:
            findings.append({
                "permission": permission,
                **details
            })
        else:
            findings.append({
                "permission": permission,
                "name": permission,
                "severity": "unknown",
                "description": "This permission is not currently included in the CyberShield permission rules.",
                "recommendation": "Review its purpose using trusted platform documentation."
            })

    counts = {
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0,
        "unknown": 0
    }

    for finding in findings:
        severity = finding["severity"]
        counts[severity] += 1

    return {
        "success": True,
        "source": source,
        "total_permissions": len(findings),
        "risk_counts": counts,
        "findings": findings,
        "limitations": [
            "This analysis evaluates declared or supplied permissions, not actual app behavior.",
            "An APK permission declaration does not prove that permission was granted.",
            "Unknown permissions require additional review.",
            "Permission risk depends on the app's purpose and context."
        ]
    }

