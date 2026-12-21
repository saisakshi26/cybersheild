
import io
import zipfile

from androguard.core.apk import APK


MAX_APK_SIZE = 50 * 1024 * 1024
ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


def extract_apk_permissions(data: bytes) -> dict:
    """Inspect APK metadata and declared permissions without executing it."""

    if not data:
        return {"success": False, "error": "The uploaded APK is empty."}

    if len(data) > MAX_APK_SIZE:
        return {"success": False, "error": "APK exceeds the 50 MB upload limit."}

    if not data.startswith(b"PK"):
        return {"success": False, "error": "Invalid APK ZIP signature."}

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            if "AndroidManifest.xml" not in archive.namelist():
                return {
                    "success": False,
                    "error": "AndroidManifest.xml was not found."
                }

        apk = APK(data, raw=True)

        if not apk.is_valid_APK():
            return {
                "success": False,
                "error": "The APK structure could not be validated."
            }

        permissions = sorted(set(apk.get_permissions()))

        manifest = apk.get_android_manifest_xml()
        declared_permissions = []

        if manifest is not None:
            for element in manifest.iter():
                tag = element.tag.split("}")[-1]

                if tag not in ("permission", "permission-group"):
                    continue

                declared_permissions.append({
                    "name": element.get(ANDROID_NS + "name"),
                    "type": tag,
                    "protection_level": element.get(
                        ANDROID_NS + "protectionLevel",
                        "not specified"
                    ),
                    "permission_group": element.get(
                        ANDROID_NS + "permissionGroup"
                    ),
                })

        return {
            "success": True,
            "app_name": apk.get_app_name() or "Unknown application",
            "package_name": apk.get_package() or "Unknown package",
            "version_name": apk.get_androidversion_name(),
            "version_code": apk.get_androidversion_code(),
            "target_sdk": apk.get_target_sdk_version(),
            "permissions": permissions,
            "total_permissions": len(permissions),
            "declared_permission_metadata": declared_permissions,
        }

    except (zipfile.BadZipFile, OSError, ValueError) as error:
        return {
            "success": False,
            "error": f"Unable to read APK: {type(error).__name__}"
        }

    except Exception as error:
        import logging
        logging.exception("APK metadata extraction failed")

        return {
            "success": False,
            "error": f"APK analysis failed: {type(error).__name__}"
        }
