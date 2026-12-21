package com.cybershield.app

import android.net.Uri
import android.os.Bundle
import android.provider.OpenableColumns
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Android
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.cybershield.app.data.CyberShieldApi
import com.cybershield.app.data.PermissionAnalysisDto
import com.cybershield.app.data.ScanHistoryItemDto
import com.cybershield.app.data.TokenStore
import com.cybershield.app.permissions.InstalledAppAudit
import com.cybershield.app.permissions.InstalledAppsScanner
import com.cybershield.app.ui.theme.CardBg
import com.cybershield.app.ui.theme.CyberCyan
import com.cybershield.app.ui.theme.CyberShieldTheme
import com.cybershield.app.ui.theme.InnerCardBg
import com.cybershield.app.ui.theme.NavyBg
import com.cybershield.app.ui.theme.RiskAmber
import com.cybershield.app.ui.theme.RiskGreen
import com.cybershield.app.ui.theme.RiskRed
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val tokenStore = TokenStore(applicationContext)
        val api = CyberShieldApi { tokenStore.apiBaseUrl }

        setContent {
            CyberShieldTheme {
                CyberShieldApp(tokenStore = tokenStore, api = api)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CyberShieldApp(tokenStore: TokenStore, api: CyberShieldApi) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    var selectedTab by remember { mutableIntStateOf(0) }
    var token by remember { mutableStateOf(tokenStore.accessToken) }
    var username by remember { mutableStateOf<String?>(null) }

    var installedApps by remember { mutableStateOf<List<InstalledAppAudit>>(emptyList()) }
    var backendAnalysis by remember { mutableStateOf<PermissionAnalysisDto?>(null) }
    var apkAnalysis by remember { mutableStateOf<PermissionAnalysisDto?>(null) }
    var scanHistory by remember { mutableStateOf<List<ScanHistoryItemDto>>(emptyList()) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var isBusy by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        installedApps = InstalledAppsScanner.scanVisibleUserApps(context)
        token?.let { activeToken ->
            api.getCurrentUsername(activeToken)
                .onSuccess { username = it }
                .onFailure {
                    tokenStore.clearToken()
                    token = null
                }
        }
    }

    Scaffold(
        containerColor = NavyBg,
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(containerColor = CardBg),
                title = {
                    Column {
                        Text(
                            text = "CYBERSHIELD",
                            color = Color.White,
                            fontWeight = FontWeight.ExtraBold,
                            fontSize = 18.sp
                        )
                        Text(
                            text = username?.let { "Connected as $it" } ?: "Permission Guardian",
                            color = CyberCyan,
                            fontSize = 11.sp
                        )
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar(containerColor = CardBg) {
                val tabs = listOf(
                    "Apps" to Icons.Default.Security,
                    "APK Scan" to Icons.Default.Android,
                    "Reports" to Icons.Default.Description,
                    "Account" to Icons.Default.Person
                )
                tabs.forEachIndexed { idx, (label, icon) ->
                    NavigationBarItem(
                        selected = selectedTab == idx,
                        onClick = { selectedTab = idx },
                        icon = { Icon(icon, contentDescription = label) },
                        label = { Text(label) }
                    )
                }
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
        ) {
            statusMessage?.let { msg ->
                Card(
                    colors = CardDefaults.cardColors(containerColor = InnerCardBg),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(bottom = 12.dp)
                ) {
                    Text(
                        text = msg,
                        color = CyberCyan,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            when (selectedTab) {
                0 -> AppsTab(
                    apps = installedApps,
                    isSignedIn = token != null,
                    isBusy = isBusy,
                    analysis = backendAnalysis,
                    onRefresh = {
                        installedApps = InstalledAppsScanner.scanVisibleUserApps(context)
                    },
                    onOpenSettings = { pkg ->
                        InstalledAppsScanner.openAppPermissionSettings(context, pkg)
                    },
                    onAnalyzeBackend = { appAudit ->
                        val activeToken = token ?: return@AppsTab
                        scope.launch {
                            isBusy = true
                            statusMessage = "Sending ${appAudit.appName} permissions to CyberShield..."
                            api.analyzePermissions(activeToken, appAudit.allDeclaredPermissions)
                                .onSuccess {
                                    backendAnalysis = it
                                    statusMessage = "Saved permission report #${it.scanId} for ${appAudit.appName}."
                                }
                                .onFailure {
                                    statusMessage = it.message ?: "Permission scan failed."
                                }
                            isBusy = false
                        }
                    }
                )

                1 -> ApkScanTab(
                    isSignedIn = token != null,
                    isBusy = isBusy,
                    analysis = apkAnalysis,
                    onPickApk = { uri ->
                        val activeToken = token ?: return@ApkScanTab
                        scope.launch {
                            isBusy = true
                            val filename = resolveDisplayName(context, uri)
                            if (!filename.lowercase().endsWith(".apk")) {
                                statusMessage = "Please select a .apk file."
                                isBusy = false
                                return@launch
                            }
                            val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                            if (bytes == null || bytes.isEmpty()) {
                                statusMessage = "Unable to read selected APK file."
                                isBusy = false
                                return@launch
                            }
                            if (bytes.size > 50 * 1024 * 1024) {
                                statusMessage = "APK exceeds the 50 MB upload limit."
                                isBusy = false
                                return@launch
                            }
                            statusMessage = "Uploading $filename for manifest analysis..."
                            api.uploadApkForScan(activeToken, filename, bytes)
                                .onSuccess {
                                    apkAnalysis = it
                                    statusMessage = "APK analysis saved as report #${it.scanId}."
                                }
                                .onFailure {
                                    statusMessage = it.message ?: "APK analysis failed."
                                }
                            isBusy = false
                        }
                    }
                )

                2 -> ReportsTab(
                    isSignedIn = token != null,
                    isBusy = isBusy,
                    history = scanHistory,
                    onRefresh = {
                        val activeToken = token ?: return@ReportsTab
                        scope.launch {
                            isBusy = true
                            api.getScanHistory(activeToken)
                                .onSuccess {
                                    scanHistory = it
                                    statusMessage = null
                                }
                                .onFailure { statusMessage = it.message }
                            isBusy = false
                        }
                    }
                )

                3 -> AccountTab(
                    tokenStore = tokenStore,
                    isSignedIn = token != null,
                    username = username,
                    isBusy = isBusy,
                    onLogin = { email, password, serverUrl ->
                        tokenStore.apiBaseUrl = serverUrl
                        scope.launch {
                            isBusy = true
                            api.loginForToken(email, password)
                                .onSuccess { newToken ->
                                    tokenStore.accessToken = newToken
                                    token = newToken
                                    api.getCurrentUsername(newToken).onSuccess { username = it }
                                    statusMessage = "Signed in to CyberShield."
                                }
                                .onFailure {
                                    statusMessage = it.message ?: "Sign in failed."
                                }
                            isBusy = false
                        }
                    },
                    onLogout = {
                        tokenStore.clearToken()
                        token = null
                        username = null
                        scanHistory = emptyList()
                        statusMessage = "Signed out."
                    }
                )
            }
        }
    }
}

@Composable
private fun AppsTab(
    apps: List<InstalledAppAudit>,
    isSignedIn: Boolean,
    isBusy: Boolean,
    analysis: PermissionAnalysisDto?,
    onRefresh: () -> Unit,
    onOpenSettings: (String) -> Unit,
    onAnalyzeBackend: (InstalledAppAudit) -> Unit
) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = CardBg)) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Installed Apps (${apps.size})", color = Color.White, fontWeight = FontWeight.Bold)
                        OutlinedButton(onClick = onRefresh) { Text("Refresh") }
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Android limits broad package visibility unless launcher intents are declared. CyberShield reads only declared/granted permissions via PackageManager and lets you manage access in Android Settings.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 11.sp
                    )
                }
            }
        }

        analysis?.let { report ->
            item {
                PermissionReportCard(title = "Backend Report #${report.scanId}", report = report)
            }
        }

        items(apps, key = { it.packageName }) { app ->
            Card(colors = CardDefaults.cardColors(containerColor = CardBg)) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(app.appName, color = Color.White, fontWeight = FontWeight.Bold)
                            Text(app.packageName, color = Color.Gray, fontSize = 11.sp)
                        }
                        Text(
                            text = "${app.highRiskCount} High · ${app.grantedSensitiveCount} Granted",
                            color = if (app.highRiskCount > 0) RiskRed else RiskGreen,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }

                    if (app.sensitivePermissions.isEmpty()) {
                        Spacer(modifier = Modifier.height(6.dp))
                        Text("No sensitive permissions flagged locally.", color = RiskGreen, fontSize = 12.sp)
                    } else {
                        Spacer(modifier = Modifier.height(8.dp))
                        app.sensitivePermissions.take(5).forEach { perm ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 3.dp)
                                    .background(InnerCardBg, RoundedCornerShape(8.dp))
                                    .padding(8.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween
                                ) {
                                    Text(perm.label, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                                    Text(
                                        text = if (perm.isGranted) "GRANTED" else "DECLARED",
                                        color = if (perm.isGranted) RiskRed else RiskAmber,
                                        fontSize = 10.sp,
                                        fontWeight = FontWeight.Bold
                                    )
                                }
                                Text(perm.riskReason, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                            }
                        }
                    }

                    Spacer(modifier = Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = { onOpenSettings(app.packageName) },
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Android Settings", fontSize = 12.sp)
                        }
                        Button(
                            onClick = { onAnalyzeBackend(app) },
                            enabled = isSignedIn && !isBusy && app.allDeclaredPermissions.isNotEmpty(),
                            colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text(
                                if (isSignedIn) "Save Scan" else "Sign in first",
                                color = Color(0xFF07111F),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ApkScanTab(
    isSignedIn: Boolean,
    isBusy: Boolean,
    analysis: PermissionAnalysisDto?,
    onPickApk: (Uri) -> Unit
) {
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) onPickApk(uri)
    }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            Card(colors = CardDefaults.cardColors(containerColor = CardBg)) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text("APK Manifest & Permission Scan", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        "Upload an APK file (up to 50 MB) to CyberShield's backend to extract AndroidManifest.xml permissions without installing it.",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.sp
                    )
                    Spacer(modifier = Modifier.height(14.dp))
                    Button(
                        onClick = { launcher.launch("application/vnd.android.package-archive") },
                        enabled = isSignedIn && !isBusy,
                        colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.UploadFile, contentDescription = null, tint = Color(0xFF07111F))
                        Text(
                            text = if (!isSignedIn) " Sign in under Account tab first" else if (isBusy) " Analyzing APK..." else " Choose & Analyze APK",
                            color = Color(0xFF07111F),
                            fontWeight = FontWeight.Bold
                        )
                    }
                }
            }
        }

        analysis?.let { report ->
            item {
                PermissionReportCard(title = report.appName ?: "APK Report #${report.scanId}", report = report)
            }
        }
    }
}

@Composable
private fun ReportsTab(
    isSignedIn: Boolean,
    isBusy: Boolean,
    history: List<ScanHistoryItemDto>,
    onRefresh: () -> Unit
) {
    LaunchedEffect(isSignedIn) {
        if (isSignedIn && history.isEmpty()) {
            onRefresh()
        }
    }

    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text("Account Security Reports", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                OutlinedButton(onClick = onRefresh, enabled = isSignedIn && !isBusy) {
                    Text("Refresh")
                }
            }
        }

        if (!isSignedIn) {
            item {
                Text("Sign in under the Account tab to view your shared CyberShield reports.", color = Color.Gray)
            }
        } else if (history.isEmpty()) {
            item {
                Text("No scan reports found yet.", color = Color.Gray)
            }
        } else {
            items(history, key = { it.id }) { item ->
                Card(colors = CardDefaults.cardColors(containerColor = CardBg)) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text(item.target, color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            "${item.scanType.uppercase()} · ${item.status} · #${item.id}",
                            color = CyberCyan,
                            fontSize = 11.sp
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun AccountTab(
    tokenStore: TokenStore,
    isSignedIn: Boolean,
    username: String?,
    isBusy: Boolean,
    onLogin: (String, String, String) -> Unit,
    onLogout: () -> Unit
) {
    var serverUrl by remember { mutableStateOf(tokenStore.apiBaseUrl) }
    var email by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Card(colors = CardDefaults.cardColors(containerColor = CardBg)) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("CyberShield Account", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 16.sp)

                OutlinedTextField(
                    value = serverUrl,
                    onValueChange = { serverUrl = it },
                    label = { Text("Backend URL (Emulator: http://10.0.2.2:8000)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                if (isSignedIn) {
                    Text("Signed in as ${username ?: "CyberShield user"}", color = RiskGreen, fontWeight = FontWeight.SemiBold)
                    OutlinedButton(onClick = onLogout, modifier = Modifier.fillMaxWidth()) {
                        Text("Sign Out")
                    }
                } else {
                    OutlinedTextField(
                        value = email,
                        onValueChange = { email = it },
                        label = { Text("Email") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("Password") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = { onLogin(email, password, serverUrl) },
                        enabled = !isBusy && email.isNotBlank() && password.isNotBlank(),
                        colors = ButtonDefaults.buttonColors(containerColor = CyberCyan),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(if (isBusy) "Signing in..." else "Sign In", color = Color(0xFF07111F), fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }
}

@Composable
private fun PermissionReportCard(title: String, report: PermissionAnalysisDto) {
    Card(colors = CardDefaults.cardColors(containerColor = CardBg)) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, color = Color.White, fontWeight = FontWeight.Bold)
            report.packageName?.let { Text(it, color = Color.Gray, fontSize = 11.sp) }
            Text(
                "Total: ${report.totalPermissions} · High: ${report.highCount} · Medium: ${report.mediumCount} · Low: ${report.lowCount}",
                color = CyberCyan,
                fontSize = 12.sp
            )
            report.findings.take(8).forEach { finding ->
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(InnerCardBg, RoundedCornerShape(8.dp))
                        .padding(8.dp)
                ) {
                    Text("[${finding.severity.uppercase()}] ${finding.name}", color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Text(finding.recommendation, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                }
            }
        }
    }
}

private fun resolveDisplayName(context: android.content.Context, uri: Uri): String {
    context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
        if (cursor.moveToFirst() && nameIdx >= 0) {
            return cursor.getString(nameIdx) ?: "upload.apk"
        }
    }
    return uri.lastPathSegment ?: "upload.apk"
}
