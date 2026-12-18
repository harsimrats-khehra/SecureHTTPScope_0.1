package com.securehttpscope

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.securehttpscope.data.BackendClient
import com.securehttpscope.data.Settings
import com.securehttpscope.monitor.AnalysisRunner
import com.securehttpscope.monitor.AutoStart
import com.securehttpscope.monitor.MonitorState
import com.securehttpscope.monitor.MonitorVpnService
import com.securehttpscope.monitor.Protection
import com.securehttpscope.ui.*
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private lateinit var settings: Settings

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        if (result.resultCode == RESULT_OK) AutoStart.start(this)
        else MonitorState.setStatus(Protection.PERMISSION_NEEDED)
    }

    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { requestVpn() }

    /** Explicit user request to start: asks for the one-time VPN approval if needed. */
    private fun requestVpn() {
        settings.userStopped = false
        val intent = VpnService.prepare(this)
        if (intent != null) vpnPermission.launch(intent) else AutoStart.start(this)
    }

    private fun startWithPermissions() {
        val needsNotification = Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        if (needsNotification) notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS) else requestVpn()
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        settings = Settings(this)
        AutoStart.ensureRunning(this)   // automatic start; never bypasses consent or a manual Stop

        setContent {
            SecureTheme {
                AppBackground {
                    var consent by remember { mutableStateOf(settings.consentAccepted) }
                    if (!consent) {
                        OnboardingScreen {
                            settings.consentAccepted = true
                            consent = true
                            startWithPermissions()
                        }
                    } else {
                        AppRoot()
                    }
                }
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun AppRoot() {
        val scope = rememberCoroutineScope()
        var tab by rememberSaveable { mutableStateOf("home") }
        var detail by rememberSaveable { mutableStateOf<String?>(null) }
        var busy by remember { mutableStateOf(false) }
        val summary by MonitorState.summary.collectAsStateWithLifecycle()
        val snackbar = remember { SnackbarHostState() }

        val actions = remember {
            Actions(
                start = { startWithPermissions() },
                stop = { AutoStart.send(this, MonitorVpnService.ACTION_STOP) },
                pause = { AutoStart.send(this, MonitorVpnService.ACTION_PAUSE) },
                resume = { AutoStart.send(this, MonitorVpnService.ACTION_RESUME) },
                analyze = {
                    scope.launch {
                        busy = true
                        AnalysisRunner.run(applicationContext)
                            .onFailure { snackbar.showSnackbar(it.message ?: "Analysis failed.") }
                        busy = false
                    }
                },
                exportPdf = {
                    val id = MonitorState.summary.value?.assessmentId
                    if (id != null) scope.launch {
                        busy = true
                        BackendClient(settings).downloadPdf(applicationContext, id).fold(
                            onSuccess = { file ->
                                val uri = FileProvider.getUriForFile(this@MainActivity, "$packageName.files", file)
                                startActivity(Intent.createChooser(
                                    Intent(Intent.ACTION_SEND).setType("application/pdf")
                                        .putExtra(Intent.EXTRA_STREAM, uri)
                                        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION),
                                    "Share security report"))
                            },
                            onFailure = { snackbar.showSnackbar(it.message ?: "Could not download the report.") },
                        )
                        busy = false
                    }
                },
                newSession = { MonitorState.newSession() },
            )
        }

        val website = detail?.let { name -> summary?.websites?.firstOrNull { it.hostname == name } }
        BackHandler(enabled = website != null) { detail = null }

        Scaffold(
            containerColor = androidx.compose.ui.graphics.Color.Transparent,
            snackbarHost = { SnackbarHost(snackbar) },
            bottomBar = {
                NavigationBar(containerColor = androidx.compose.ui.graphics.Color.White.copy(alpha = 0.92f)) {
                    listOf(
                        Triple("home", "Home", Icons.Default.Home),
                        Triple("reports", "Reports", Icons.Default.BarChart),
                        Triple("monitor", "Monitor", Icons.Default.MonitorHeart),
                        Triple("settings", "Settings", Icons.Default.Settings),
                    ).forEach { (id, label, icon) ->
                        NavigationBarItem(
                            selected = tab == id && website == null,
                            onClick = { tab = id; detail = null },
                            icon = { Icon(icon, label) },
                            label = { Text(label) },
                        )
                    }
                }
            },
        ) { padding ->
            androidx.compose.foundation.layout.Box(Modifier.fillMaxSize().padding(bottom = padding.calculateBottomPadding())) {
                when {
                    website != null -> ScanDetailsScreen(website) { detail = null }
                    tab == "home" -> HomeScreen(busy, actions) { detail = it }
                    tab == "reports" -> ThreatReportScreen(busy, actions)
                    tab == "monitor" -> MonitorScreen(this@MainActivity, actions)
                    else -> SettingsScreen(this@MainActivity)
                }
            }
        }
    }
}
