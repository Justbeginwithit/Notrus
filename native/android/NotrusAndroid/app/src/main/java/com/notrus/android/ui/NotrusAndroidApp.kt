@file:OptIn(
    androidx.compose.foundation.ExperimentalFoundationApi::class,
    androidx.compose.foundation.layout.ExperimentalLayoutApi::class,
)

package com.notrus.android.ui

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import android.view.HapticFeedbackConstants
import android.view.View
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.automirrored.rounded.Chat
import androidx.compose.material.icons.automirrored.rounded.Send
import androidx.compose.material.icons.automirrored.rounded.VolumeUp
import androidx.compose.material.icons.rounded.AttachFile
import androidx.compose.material.icons.rounded.Call
import androidx.compose.material.icons.rounded.CallEnd
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Download
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Mic
import androidx.compose.material.icons.rounded.MicOff
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.Person
import androidx.compose.material.icons.rounded.PersonAdd
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Settings
import androidx.compose.material.icons.rounded.Upload
import androidx.compose.material.icons.rounded.WarningAmber
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.BottomAppBar
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledIconButton
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedIconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.key
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.notrus.android.BuildConfig
import com.notrus.android.model.ActiveCallState
import com.notrus.android.model.AndroidContactTrustRecord
import com.notrus.android.model.AppUiState
import com.notrus.android.model.AudioDiagnosticsReport
import com.notrus.android.model.CallDirection
import com.notrus.android.model.CallPhase
import com.notrus.android.model.CachedCallState
import com.notrus.android.model.ConversationThread
import com.notrus.android.model.DecryptedMessage
import com.notrus.android.model.DeviceInventoryAlias
import com.notrus.android.model.DeviceInventoryProfile
import com.notrus.android.model.NotificationContentVisibility
import com.notrus.android.model.NotificationLockscreenVisibility
import com.notrus.android.model.RelayLinkedDevice
import com.notrus.android.model.RelayCallSignal
import com.notrus.android.model.RelayUser
import com.notrus.android.model.SecureAttachmentReference
import com.notrus.android.model.selectedThread
import com.notrus.android.ui.theme.NotrusColorTheme
import com.notrus.android.ui.theme.NotrusThemeMode
import kotlinx.coroutines.delay
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

private const val DefaultStatusMessage = "Android native client ready."
private const val MinimumDirectorySearchLength = 3
private const val MessageAutoScrollDelayMs = 80L
private val PanelShape = RoundedCornerShape(26.dp)
private val RowShape = RoundedCornerShape(24.dp)
private val BubbleShape = RoundedCornerShape(24.dp)
private val PillTextFieldShape = RoundedCornerShape(28.dp)

private enum class WorkspaceDestination(
    val label: String,
    val icon: ImageVector,
    val showInNavigation: Boolean = true,
) {
    Chats("Chats", Icons.AutoMirrored.Rounded.Chat),
    Calls("Calls", Icons.Rounded.Call),
    Contacts("Contacts", Icons.Rounded.Person),
    Security("Security", Icons.Rounded.Security),
    Settings("Settings", Icons.Rounded.Settings),
    Archived("Archived", Icons.Rounded.Lock, showInNavigation = false),
}

private enum class BannerTone {
    Info,
    Warning,
    Success,
}

private data class CallHistoryUiRow(
    val id: String,
    val thread: ConversationThread,
    val call: CachedCallState,
    val remoteName: String,
    val title: String,
    val subtitle: String,
    val incoming: Boolean,
    val failed: Boolean,
)

private enum class NotrusHaptic {
    Light,
    Medium,
    Success,
    Warning,
}

private fun View.performNotrusHaptic(
    enabled: Boolean,
    type: NotrusHaptic,
) {
    if (!enabled) return
    val feedback = when (type) {
        NotrusHaptic.Light -> HapticFeedbackConstants.VIRTUAL_KEY
        NotrusHaptic.Medium -> HapticFeedbackConstants.LONG_PRESS
        NotrusHaptic.Success -> HapticFeedbackConstants.CONFIRM
        NotrusHaptic.Warning -> HapticFeedbackConstants.REJECT
    }
    performHapticFeedback(feedback)
}

private fun statusMessageNeedsSuccessHaptic(message: String): Boolean {
    val normalized = message.lowercase(Locale.getDefault())
    return listOf(
        "saved ",
        "imported ",
        "restored ",
        "exported ",
    ).any { normalized.contains(it) }
}

private data class PendingAttachmentSaveRequest(
    val reference: SecureAttachmentReference,
    val threadId: String,
)

@Composable
fun NotrusAndroidApp(
    state: AppUiState,
    viewModel: NotrusViewModel,
    activity: FragmentActivity,
) {
    var pendingAttachmentSave by remember { mutableStateOf<PendingAttachmentSaveRequest?>(null) }
    var pendingCallStartThreadId by remember { mutableStateOf<String?>(null) }
    var pendingCallAccept by remember { mutableStateOf(false) }
    val focusManager = LocalFocusManager.current
    val hapticView = LocalView.current
    fun microphonePermissionGranted(): Boolean =
        ContextCompat.checkSelfPermission(activity, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED

    fun updateMicrophonePermissionSnapshot() {
        viewModel.updateMicrophonePermissionStatus(if (microphonePermissionGranted()) "granted" else "denied")
    }

    fun openAndroidAppSettings() {
        activity.startActivity(
            Intent(
                Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
                Uri.fromParts("package", activity.packageName, null),
            ),
        )
    }

    val importArchiveLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        uri?.let { viewModel.importProfile(activity, it) }
    }
    val exportArchiveLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        viewModel.completePreparedProfileExport(uri)
    }
    val importChatBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        uri?.let { viewModel.importChatBackup(activity, it) }
    }
    val exportChatBackupLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        viewModel.completePreparedChatBackupExport(uri)
    }
    val addAttachmentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenMultipleDocuments(),
    ) { uris ->
        uris.forEach(viewModel::addPendingAttachment)
    }
    val saveAttachmentLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("*/*"),
    ) { destination ->
        val pending = pendingAttachmentSave
        if (destination != null && pending != null) {
            viewModel.saveAttachment(
                activity = activity,
                threadId = pending.threadId,
                reference = pending.reference,
                destinationUri = destination,
            )
        }
        pendingAttachmentSave = null
    }
    val microphonePermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        val permanentlyDenied = !granted &&
            !ActivityCompat.shouldShowRequestPermissionRationale(activity, Manifest.permission.RECORD_AUDIO)
        viewModel.updateMicrophonePermissionStatus(if (granted) "granted" else if (permanentlyDenied) "permanently-denied" else "denied")
        if (granted) {
            pendingCallStartThreadId?.let(viewModel::startVoiceCall)
            if (pendingCallAccept) {
                viewModel.acceptActiveCall()
            }
        } else {
            viewModel.onMicrophonePermissionDenied(permanentlyDenied)
        }
        pendingCallStartThreadId = null
        pendingCallAccept = false
    }

    fun requestMicrophoneThenStartCall(threadId: String) {
        updateMicrophonePermissionSnapshot()
        if (microphonePermissionGranted()) {
            viewModel.startVoiceCall(threadId)
            return
        }
        pendingCallStartThreadId = threadId
        pendingCallAccept = false
        viewModel.onMicrophonePermissionPromptStarted()
        microphonePermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
    }

    fun requestMicrophoneThenAcceptCall() {
        updateMicrophonePermissionSnapshot()
        if (microphonePermissionGranted()) {
            viewModel.acceptActiveCall()
            return
        }
        pendingCallStartThreadId = null
        pendingCallAccept = true
        viewModel.onMicrophonePermissionPromptStarted()
        microphonePermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
    }

    var destination by rememberSaveable { mutableStateOf(WorkspaceDestination.Chats) }
    var chatQuery by rememberSaveable { mutableStateOf("") }

    LaunchedEffect(Unit) {
        updateMicrophonePermissionSnapshot()
    }

    LaunchedEffect(state.statusMessage, state.isBusy) {
        val message = state.statusMessage
        if (!state.isBusy && message != DefaultStatusMessage) {
            if (statusMessageNeedsSuccessHaptic(message)) {
                hapticView.performNotrusHaptic(state.hapticFeedbackEnabled, NotrusHaptic.Success)
            }
            delay(4200)
            viewModel.dismissStatusMessage(message)
        }
    }

    LaunchedEffect(state.errorMessage) {
        val message = state.errorMessage
        if (!message.isNullOrBlank()) {
            hapticView.performNotrusHaptic(state.hapticFeedbackEnabled, NotrusHaptic.Warning)
            delay(5200)
            viewModel.dismissErrorMessage(message)
        }
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val wideLayout = maxWidth >= 900.dp
        val showChatDetail = destination == WorkspaceDestination.Chats && !wideLayout && state.selectedThread != null

        BackHandler(enabled = showChatDetail) {
            viewModel.clearSelectedThread()
        }

        when {
            state.vaultLocked -> UnlockView(state = state, onUnlock = { viewModel.unlock(activity) })
            state.profiles.isEmpty() -> OnboardingView(
                state = state,
                viewModel = viewModel,
                onImportArchive = {
                    if (viewModel.canChooseRecoveryImportFile()) {
                        importArchiveLauncher.launch(arrayOf("application/json", "text/*", "*/*"))
                    }
                },
            )
            else -> WorkspaceScaffold(
                state = state,
                viewModel = viewModel,
                activity = activity,
                enhancedVisuals = state.visualEffectsEnabled,
                destination = destination,
                onDestinationChange = { destination = it },
                onStartVoiceCall = ::requestMicrophoneThenStartCall,
                onAcceptCall = ::requestMicrophoneThenAcceptCall,
                onOpenAppSettings = ::openAndroidAppSettings,
                wideLayout = wideLayout,
                chatQuery = chatQuery,
                onChatQueryChange = { chatQuery = it },
                onExportArchive = {
                    focusManager.clearFocus(force = true)
                    viewModel.prepareCurrentProfileExport(activity) { suggestedFileName ->
                        exportArchiveLauncher.launch(suggestedFileName)
                    }
                },
                onImportArchive = {
                    focusManager.clearFocus(force = true)
                    if (viewModel.canChooseRecoveryImportFile()) {
                        importArchiveLauncher.launch(arrayOf("application/json", "text/*", "*/*"))
                    }
                },
                onExportChatBackup = {
                    focusManager.clearFocus(force = true)
                    viewModel.prepareCurrentChatBackupExport(activity) { suggestedFileName ->
                        exportChatBackupLauncher.launch(suggestedFileName)
                    }
                },
                onImportChatBackup = {
                    focusManager.clearFocus(force = true)
                    if (viewModel.canChooseChatBackupImportFile()) {
                        importChatBackupLauncher.launch(arrayOf("application/json", "text/*", "*/*"))
                    }
                },
                onAttachFiles = {
                    focusManager.clearFocus(force = true)
                    addAttachmentLauncher.launch(arrayOf("*/*"))
                },
                onSaveAttachment = { threadId, reference ->
                    pendingAttachmentSave = PendingAttachmentSaveRequest(
                        reference = reference,
                        threadId = threadId,
                    )
                    val defaultName = reference.fileName.ifBlank { "notrus-attachment.bin" }
                    saveAttachmentLauncher.launch(defaultName)
                },
            )
        }
    }
}

@Composable
private fun UnlockView(
    state: AppUiState,
    onUnlock: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 24.dp, vertical = 32.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Surface(
                shape = CircleShape,
                color = MaterialTheme.colorScheme.primaryContainer,
            ) {
                Icon(
                    imageVector = Icons.Rounded.Lock,
                    contentDescription = null,
                    modifier = Modifier.padding(18.dp),
                    tint = MaterialTheme.colorScheme.onPrimaryContainer,
                )
            }
            Spacer(modifier = Modifier.height(20.dp))
            Text(
                text = "Unlock local vault",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Use device authentication to reopen the encrypted workspace on this Android device.",
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(24.dp))
            Button(
                onClick = onUnlock,
                shape = RoundedCornerShape(18.dp),
            ) {
                Text("Unlock")
            }
            state.errorMessage?.let {
                Spacer(modifier = Modifier.height(16.dp))
                StatusBanner(
                    message = it,
                    tone = BannerTone.Warning,
                )
            }
        }
    }
}

@Composable
private fun OnboardingView(
    state: AppUiState,
    viewModel: NotrusViewModel,
    onImportArchive: () -> Unit,
) {
    val scrollState = rememberScrollState()
    val focusManager = LocalFocusManager.current
    Surface(
        modifier = Modifier.fillMaxSize(),
        color = MaterialTheme.colorScheme.background,
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(scrollState)
                .padding(horizontal = 20.dp, vertical = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text(
                text = "Set up Notrus",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground,
            )
            Text(
                text = "Create a device-protected profile or recover an existing account. Chat history restore is a separate encrypted backup action after the account exists locally.",
                style = MaterialTheme.typography.bodyLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            if (state.isBusy) {
                AppLoadingIndicator(
                    enhanced = state.visualEffectsEnabled,
                    modifier = Modifier.fillMaxWidth(),
                )
            }

            state.errorMessage?.let {
                StatusBanner(message = it, tone = BannerTone.Warning)
            }

            if (state.statusMessage != DefaultStatusMessage) {
                StatusBanner(message = state.statusMessage, tone = BannerTone.Info)
            }

            SectionCard(
                title = "Create profile",
                subtitle = "The local vault is encrypted. Android Keystore protects the wrap key, and the app can reopen local state with device authentication.",
            ) {
                OutlinedTextField(
                    value = state.relayOriginInput,
                    onValueChange = viewModel::updateRelayOrigin,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Relay origin") },
                    shape = PillTextFieldShape,
                )
                OutlinedTextField(
                    value = state.onboardingDisplayName,
                    onValueChange = viewModel::updateOnboardingDisplayName,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Display name") },
                    shape = PillTextFieldShape,
                )
                OutlinedTextField(
                    value = state.onboardingUsername,
                    onValueChange = viewModel::updateOnboardingUsername,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Username") },
                    shape = PillTextFieldShape,
                )
                Button(
                    onClick = {
                        focusManager.clearFocus(force = true)
                        viewModel.createProfile()
                    },
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                ) {
                    if (state.isBusy) {
                        CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                    } else {
                        Text("Create Android profile")
                    }
                }
            }

            SectionCard(
                title = "Recover account",
                subtitle = "Restores account identity and future messaging. It does not restore old readable chat history by itself.",
            ) {
                OutlinedTextField(
                    value = state.importPassphrase,
                    onValueChange = viewModel::updateImportPassphrase,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Import passphrase") },
                    shape = PillTextFieldShape,
                )
                FilledTonalButton(
                    onClick = {
                        focusManager.clearFocus(force = true)
                        onImportArchive()
                    },
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                ) {
                    Icon(Icons.Rounded.Upload, contentDescription = null)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text("Choose archive")
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun WorkspaceScaffold(
    state: AppUiState,
    viewModel: NotrusViewModel,
    activity: FragmentActivity,
    enhancedVisuals: Boolean,
    destination: WorkspaceDestination,
    onDestinationChange: (WorkspaceDestination) -> Unit,
    onStartVoiceCall: (String) -> Unit,
    onAcceptCall: () -> Unit,
    onOpenAppSettings: () -> Unit,
    wideLayout: Boolean,
    chatQuery: String,
    onChatQueryChange: (String) -> Unit,
    onExportArchive: () -> Unit,
    onImportArchive: () -> Unit,
    onExportChatBackup: () -> Unit,
    onImportChatBackup: () -> Unit,
    onAttachFiles: () -> Unit,
    onSaveAttachment: (String, SecureAttachmentReference) -> Unit,
) {
    val selectedThread = state.selectedThread
    val showConversationDetail = destination == WorkspaceDestination.Chats && !wideLayout && selectedThread != null
    var messageSearchActive by rememberSaveable { mutableStateOf(false) }
    var messageSearchQuery by rememberSaveable(selectedThread?.id) { mutableStateOf("") }
    var activeMessageSearchMatchIndex by rememberSaveable(selectedThread?.id) { mutableStateOf(0) }
    var callFullscreenVisible by rememberSaveable { mutableStateOf(false) }
    var conversationInfoThreadId by rememberSaveable { mutableStateOf<String?>(null) }
    val conversationInfoThread = remember(conversationInfoThreadId, state.threads, state.archivedThreads) {
        conversationInfoThreadId?.let { id ->
            (state.threads + state.archivedThreads).firstOrNull { it.id == id }
        }
    }
    val messageSearchMatches = remember(selectedThread?.messages, messageSearchQuery) {
        val query = messageSearchQuery.trim()
        val messages = selectedThread?.messages.orEmpty()
        if (query.isBlank()) {
            emptyList()
        } else {
            messages.mapIndexedNotNull { index, message ->
                index.takeIf { messageMatchesSearch(message, query) }
            }
        }
    }
    val activeSearchMessageId = messageSearchMatches
        .getOrNull(activeMessageSearchMatchIndex.coerceIn(0, (messageSearchMatches.size - 1).coerceAtLeast(0)))
        ?.let { selectedThread?.messages?.getOrNull(it)?.id }
    val messageSearchEnabled = destination == WorkspaceDestination.Chats &&
        selectedThread != null &&
        selectedThread.messages.isNotEmpty()

    LaunchedEffect(destination, selectedThread?.id) {
        if (destination != WorkspaceDestination.Chats || selectedThread == null) {
            messageSearchActive = false
            messageSearchQuery = ""
            activeMessageSearchMatchIndex = 0
        }
    }

    LaunchedEffect(messageSearchQuery, messageSearchMatches.size) {
        activeMessageSearchMatchIndex = activeMessageSearchMatchIndex.coerceIn(
            0,
            (messageSearchMatches.size - 1).coerceAtLeast(0),
        )
    }

    LaunchedEffect(state.activeCall?.callId, state.activeCall?.phase, state.callForegroundPresentation) {
        val call = state.activeCall
        callFullscreenVisible = when {
            call == null -> false
            call.phase == CallPhase.Incoming -> state.callForegroundPresentation == "fullscreen"
            else -> true
        }
    }

    BackHandler(enabled = callFullscreenVisible && state.activeCall != null) {
        callFullscreenVisible = false
    }

    Scaffold(
        containerColor = Color.Transparent,
        contentWindowInsets = WindowInsets(0.dp),
        topBar = {
            WorkspaceTopBar(
                state = state,
                showConversationDetail = showConversationDetail,
                selectedThread = selectedThread,
                onBack = viewModel::clearSelectedThread,
                onRefresh = viewModel::refresh,
                onHideConversation = viewModel::hideConversation,
                onDeleteConversationHistory = viewModel::deleteConversationHistory,
                onResetConversationSession = viewModel::resetConversationSession,
                onToggleConversationMuted = viewModel::toggleConversationMuted,
                onStartVoiceCall = onStartVoiceCall,
                onOpenConversationInfo = { conversationInfoThreadId = it.id },
                messageSearchEnabled = messageSearchEnabled,
                messageSearchActive = messageSearchActive,
                messageSearchQuery = messageSearchQuery,
                currentMessageSearchMatch = if (messageSearchMatches.isEmpty()) 0 else activeMessageSearchMatchIndex + 1,
                messageSearchMatchCount = messageSearchMatches.size,
                onOpenMessageSearch = { messageSearchActive = true },
                onMessageSearchQueryChange = {
                    messageSearchQuery = it
                    activeMessageSearchMatchIndex = 0
                },
                onPreviousMessageSearchMatch = {
                    if (messageSearchMatches.isNotEmpty()) {
                        activeMessageSearchMatchIndex =
                            if (activeMessageSearchMatchIndex <= 0) messageSearchMatches.lastIndex else activeMessageSearchMatchIndex - 1
                    }
                },
                onNextMessageSearchMatch = {
                    if (messageSearchMatches.isNotEmpty()) {
                        activeMessageSearchMatchIndex =
                            if (activeMessageSearchMatchIndex >= messageSearchMatches.lastIndex) 0 else activeMessageSearchMatchIndex + 1
                    }
                },
                onCloseMessageSearch = {
                    messageSearchActive = false
                    messageSearchQuery = ""
                    activeMessageSearchMatchIndex = 0
                },
                enhancedVisuals = enhancedVisuals,
            )
        },
        bottomBar = {
            if (!wideLayout && !showConversationDetail) {
                BottomAppBar(
                    modifier = Modifier
                        .padding(
                            horizontal = if (enhancedVisuals) 16.dp else 0.dp,
                            vertical = if (enhancedVisuals) 10.dp else 0.dp,
                        )
                        .clip(if (enhancedVisuals) PanelShape else RoundedCornerShape(0.dp)),
                    tonalElevation = 0.dp,
                    containerColor = if (enhancedVisuals) {
                        MaterialTheme.colorScheme.surface.copy(alpha = 0.78f)
                    } else {
                        MaterialTheme.colorScheme.surface
                    },
                ) {
                    WorkspaceDestination.entries.filter { it.showInNavigation }.forEach { item ->
                        NavigationBarItem(
                            selected = destination == item,
                            onClick = { onDestinationChange(item) },
                            icon = { Icon(item.icon, contentDescription = item.label) },
                            label = { Text(item.label) },
                        )
                    }
                }
            }
        },
        floatingActionButton = {
            if (destination == WorkspaceDestination.Chats && !showConversationDetail && state.activeCall == null) {
                FilledTonalButton(
                    onClick = { onDestinationChange(WorkspaceDestination.Contacts) },
                    shape = RoundedCornerShape(18.dp),
                ) {
                    Icon(Icons.Rounded.PersonAdd, contentDescription = null)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text("New chat")
                }
            }
        },
    ) { padding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(screenBackgroundBrush())
                .padding(padding),
        ) {
            Row(modifier = Modifier.fillMaxSize()) {
                if (wideLayout) {
                    NavigationRail(
                        containerColor = MaterialTheme.colorScheme.surface.copy(alpha = if (enhancedVisuals) 0.78f else 1f),
                        modifier = Modifier
                            .fillMaxHeight()
                            .padding(
                                start = if (enhancedVisuals) 12.dp else 0.dp,
                                top = if (enhancedVisuals) 12.dp else 0.dp,
                                bottom = if (enhancedVisuals) 12.dp else 0.dp,
                            )
                            .clip(if (enhancedVisuals) PanelShape else RoundedCornerShape(0.dp)),
                    ) {
                        Spacer(modifier = Modifier.height(12.dp))
                        WorkspaceDestination.entries.filter { it.showInNavigation }.forEach { item ->
                            NavigationRailItem(
                                selected = destination == item,
                                onClick = { onDestinationChange(item) },
                                icon = { Icon(item.icon, contentDescription = item.label) },
                                label = { Text(item.label) },
                            )
                        }
                    }
                }

                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxSize(),
                ) {
                    if (state.showSyncProgress) {
                        AppLoadingIndicator(
                            enhanced = enhancedVisuals,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    GlobalBanners(
                        errorMessage = state.errorMessage,
                        statusMessage = state.statusMessage,
                        transparencyWarnings = state.transparency.warnings,
                        transparencyResetAvailable = state.transparencyResetAvailable,
                        onResetTransparency = viewModel::resetTransparencyTrust,
                        showTransparencyWarning = destination != WorkspaceDestination.Security,
                        enhancedVisuals = enhancedVisuals,
                    )

                    AnimatedVisibility(
                        visible = state.activeCall != null && !callFullscreenVisible,
                        enter = fadeIn(tween(160)) + expandVertically(tween(180, easing = FastOutSlowInEasing)),
                        exit = fadeOut(tween(120)) + shrinkVertically(tween(160, easing = FastOutSlowInEasing)),
                    ) {
                        state.activeCall?.let { call ->
                            CompactCallPill(
                                call = call,
                                hapticsEnabled = state.hapticFeedbackEnabled,
                                onExpand = {
                                    callFullscreenVisible = true
                                },
                                onEnd = viewModel::endActiveCall,
                                onDismiss = viewModel::dismissActiveCall,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                            )
                        }
                    }

                    AnimatedContent(
                        targetState = destination,
                        transitionSpec = {
                            val enterDuration = if (enhancedVisuals) 150 else 0
                            val exitDuration = if (enhancedVisuals) 100 else 0
                            (fadeIn(tween(enterDuration)) + slideInHorizontally(tween(enterDuration)) { width -> width / 42 }) togetherWith
                                fadeOut(tween(exitDuration))
                        },
                        label = "workspace-destination",
                    ) { currentDestination ->
                        when (currentDestination) {
                            WorkspaceDestination.Chats -> ChatsScreen(
                                state = state,
                                viewModel = viewModel,
                                activity = activity,
                                enhancedVisuals = enhancedVisuals,
                                chatQuery = chatQuery,
                                onChatQueryChange = onChatQueryChange,
                                onShowContacts = { onDestinationChange(WorkspaceDestination.Contacts) },
                                onShowArchived = { onDestinationChange(WorkspaceDestination.Archived) },
                                onAttachFiles = onAttachFiles,
                                onSaveAttachment = onSaveAttachment,
                                onStartVoiceCall = onStartVoiceCall,
                                onAcceptCall = onAcceptCall,
                                onOpenAppSettings = onOpenAppSettings,
                                wideLayout = wideLayout,
                                messageSearchQuery = messageSearchQuery,
                                activeSearchMessageId = activeSearchMessageId,
                            )

                            WorkspaceDestination.Calls -> CallsScreen(
                                state = state,
                                enhancedVisuals = enhancedVisuals,
                                onOpenChat = { threadId, remoteUserId ->
                                    onDestinationChange(WorkspaceDestination.Chats)
                                    viewModel.openCallHistoryThread(activity, threadId, remoteUserId)
                                },
                                onStartVoiceCall = onStartVoiceCall,
                                onDismissCall = viewModel::dismissActiveCall,
                                onEndCall = viewModel::endActiveCall,
                            )

                            WorkspaceDestination.Contacts -> ContactsScreen(
                                state = state,
                                viewModel = viewModel,
                                activity = activity,
                                enhancedVisuals = enhancedVisuals,
                                onOpenChat = { userId ->
                                    onDestinationChange(WorkspaceDestination.Chats)
                                    viewModel.openDirectChat(activity, userId)
                                },
                            )

                            WorkspaceDestination.Archived -> ArchivedChatsScreen(
                                state = state,
                                viewModel = viewModel,
                                enhancedVisuals = enhancedVisuals,
                            )

                            WorkspaceDestination.Security -> SecurityScreen(
                                state = state,
                                viewModel = viewModel,
                                activity = activity,
                                enhancedVisuals = enhancedVisuals,
                            )

                            WorkspaceDestination.Settings -> SettingsScreen(
                                state = state,
                                viewModel = viewModel,
                                activity = activity,
                                enhancedVisuals = enhancedVisuals,
                                onExportArchive = onExportArchive,
                                onImportArchive = onImportArchive,
                                onExportChatBackup = onExportChatBackup,
                                onImportChatBackup = onImportChatBackup,
                                onOpenSecurity = { onDestinationChange(WorkspaceDestination.Security) },
                                onOpenAppSettings = onOpenAppSettings,
                            )
                        }
                    }
                }
            }

            if (callFullscreenVisible) {
                state.activeCall?.let { call ->
                    FullscreenCallOverlay(
                        call = call,
                        hapticsEnabled = state.hapticFeedbackEnabled,
                        onMinimize = { callFullscreenVisible = false },
                        onOpenChat = {
                            callFullscreenVisible = false
                            onDestinationChange(WorkspaceDestination.Chats)
                            viewModel.selectThread(call.threadId)
                        },
                        onAccept = onAcceptCall,
                        onDecline = viewModel::declineActiveCall,
                        onEnd = viewModel::endActiveCall,
                        onDismiss = viewModel::dismissActiveCall,
                        onToggleMute = viewModel::toggleActiveCallMuted,
                        onToggleSpeaker = viewModel::toggleActiveCallSpeaker,
                        onOpenAppSettings = onOpenAppSettings,
                        modifier = Modifier
                            .fillMaxSize()
                            .align(Alignment.Center),
                    )
                }
            }

            conversationInfoThread?.let { thread ->
                AlertDialog(
                    onDismissRequest = { conversationInfoThreadId = null },
                    title = { Text("Conversation info") },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            DetailLine(label = "Protocol", value = thread.protocolLabel)
                            DetailLine(label = "Transport", value = thread.protocol)
                            DetailLine(label = "Participants", value = thread.participants.size.toString())
                            DetailLine(label = "Local access", value = if (thread.supported) "Can decrypt and send" else "Read only")
                            DetailLine(label = "Notifications", value = if (thread.muted) "Muted" else "Enabled")
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = { conversationInfoThreadId = null }) {
                            Text("Done")
                        }
                    },
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun WorkspaceTopBar(
    state: AppUiState,
    showConversationDetail: Boolean,
    selectedThread: ConversationThread?,
    onBack: () -> Unit,
    onRefresh: () -> Unit,
    onHideConversation: (String) -> Unit,
    onDeleteConversationHistory: (String) -> Unit,
    onResetConversationSession: (String) -> Unit,
    onToggleConversationMuted: (String) -> Unit,
    onStartVoiceCall: (String) -> Unit,
    onOpenConversationInfo: (ConversationThread) -> Unit,
    messageSearchEnabled: Boolean,
    messageSearchActive: Boolean,
    messageSearchQuery: String,
    currentMessageSearchMatch: Int,
    messageSearchMatchCount: Int,
    onOpenMessageSearch: () -> Unit,
    onMessageSearchQueryChange: (String) -> Unit,
    onPreviousMessageSearchMatch: () -> Unit,
    onNextMessageSearchMatch: () -> Unit,
    onCloseMessageSearch: () -> Unit,
    enhancedVisuals: Boolean,
) {
    val hapticView = LocalView.current
    fun haptic(type: NotrusHaptic = NotrusHaptic.Light) {
        hapticView.performNotrusHaptic(state.hapticFeedbackEnabled, type)
    }

    val title = if (showConversationDetail && selectedThread != null) {
        selectedThread.title.ifBlank { "Conversation" }
    } else {
        "Notrus"
    }
    val subtitle = if (showConversationDetail && selectedThread != null) {
        participantsSummary(selectedThread, state.currentIdentity?.id)
    } else {
        state.currentIdentity?.let { "@${it.username}" } ?: "Secure messaging"
    }
    val containerColor by animateColorAsState(
        targetValue = if (enhancedVisuals) {
            lerp(MaterialTheme.colorScheme.surface, MaterialTheme.colorScheme.primary, 0.025f).copy(alpha = 0.9f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        animationSpec = tween(durationMillis = if (enhancedVisuals) 260 else 120),
        label = "topbar-container",
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(horizontal = 16.dp, vertical = 10.dp)
            .clip(PanelShape)
            .background(containerColor)
            .padding(horizontal = 14.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        if (messageSearchActive && messageSearchEnabled) {
            MessageSearchTopBarContent(
                query = messageSearchQuery,
                currentMatch = currentMessageSearchMatch,
                matchCount = messageSearchMatchCount,
                onQueryChange = onMessageSearchQueryChange,
                onPrevious = onPreviousMessageSearchMatch,
                onNext = onNextMessageSearchMatch,
                onClose = onCloseMessageSearch,
            )
            return@Row
        }

        if (showConversationDetail && selectedThread != null) {
            IconButton(onClick = {
                haptic()
                onBack()
            }) {
                Icon(
                    Icons.AutoMirrored.Rounded.ArrowBack,
                    contentDescription = "Back",
                    tint = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        if (messageSearchEnabled && !(showConversationDetail && selectedThread != null)) {
            IconButton(onClick = {
                haptic()
                onOpenMessageSearch()
            }) {
                Icon(
                    Icons.Rounded.Search,
                    contentDescription = "Search messages",
                    tint = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
        if (state.currentIdentity != null) {
            if (showConversationDetail && selectedThread != null) {
                var actionsExpanded by rememberSaveable(selectedThread.id) { mutableStateOf(false) }
                val callsHealth = state.relayHealth?.calls
                val callAvailable = state.callsEnabled &&
                    callsHealth?.let { it.signalingEnabled == true && it.voiceEnabled == true } == true &&
                    selectedThread.participantIds.size == 2 &&
                    state.activeCall == null
                IconButton(
                    onClick = {
                        haptic(NotrusHaptic.Medium)
                        onStartVoiceCall(selectedThread.id)
                    },
                    enabled = callAvailable,
                ) {
                    Icon(
                        Icons.Rounded.Call,
                        contentDescription = "Start voice call",
                        tint = if (callAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                IconButton(
                    onClick = {
                        haptic()
                        onOpenMessageSearch()
                    },
                    enabled = messageSearchEnabled,
                ) {
                    Icon(
                        Icons.Rounded.Search,
                        contentDescription = "Search messages",
                        tint = MaterialTheme.colorScheme.onSurface,
                    )
                }
                Box {
                    IconButton(onClick = {
                        haptic(NotrusHaptic.Medium)
                        actionsExpanded = true
                    }) {
                        Icon(
                            Icons.Rounded.MoreVert,
                            contentDescription = "Conversation actions",
                            tint = MaterialTheme.colorScheme.onSurface,
                        )
                    }
                    DropdownMenu(
                        expanded = actionsExpanded,
                        onDismissRequest = { actionsExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("Refresh") },
                            leadingIcon = { Icon(Icons.Rounded.Refresh, contentDescription = null) },
                            onClick = {
                                haptic()
                                actionsExpanded = false
                                onRefresh()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Archive chat") },
                            onClick = {
                                haptic(NotrusHaptic.Success)
                                actionsExpanded = false
                                onHideConversation(selectedThread.id)
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Conversation info") },
                            leadingIcon = { Icon(Icons.Rounded.Info, contentDescription = null) },
                            onClick = {
                                haptic()
                                actionsExpanded = false
                                onOpenConversationInfo(selectedThread)
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(if (selectedThread.muted) "Unmute notifications" else "Mute notifications") },
                            onClick = {
                                haptic()
                                actionsExpanded = false
                                onToggleConversationMuted(selectedThread.id)
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Delete local history") },
                            leadingIcon = { Icon(Icons.Rounded.Delete, contentDescription = null) },
                            onClick = {
                                haptic(NotrusHaptic.Warning)
                                actionsExpanded = false
                                onDeleteConversationHistory(selectedThread.id)
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Reset secure session") },
                            leadingIcon = { Icon(Icons.Rounded.Security, contentDescription = null) },
                            onClick = {
                                haptic(NotrusHaptic.Warning)
                                actionsExpanded = false
                                onResetConversationSession(selectedThread.id)
                            },
                        )
                    }
                }
            }
            if (!(showConversationDetail && selectedThread != null)) {
                IconButton(onClick = {
                    haptic()
                    onRefresh()
                }) {
                    Icon(
                        Icons.Rounded.Refresh,
                        contentDescription = "Refresh",
                        tint = MaterialTheme.colorScheme.onSurface,
                    )
                }
            }
        }
    }
}

@Composable
private fun RowScope.MessageSearchTopBarContent(
    query: String,
    currentMatch: Int,
    matchCount: Int,
    onQueryChange: (String) -> Unit,
    onPrevious: () -> Unit,
    onNext: () -> Unit,
    onClose: () -> Unit,
) {
    IconButton(
        onClick = onClose,
        modifier = Modifier.size(40.dp),
    ) {
        Icon(
            Icons.Rounded.Close,
            contentDescription = "Close message search",
            tint = MaterialTheme.colorScheme.onSurface,
        )
    }
    Surface(
        modifier = Modifier.weight(1f),
        shape = RoundedCornerShape(18.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.72f),
        tonalElevation = 0.dp,
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                Icons.Rounded.Search,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            BasicTextField(
                value = query,
                onValueChange = onQueryChange,
                modifier = Modifier.weight(1f),
                singleLine = true,
                cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                textStyle = MaterialTheme.typography.bodyMedium.copy(
                    color = MaterialTheme.colorScheme.onSurface,
                ),
                decorationBox = { innerTextField ->
                    Box(contentAlignment = Alignment.CenterStart) {
                        if (query.isBlank()) {
                            Text(
                                text = "Search messages",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f),
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        innerTextField()
                    }
                },
            )
        }
    }
    if (query.isNotBlank()) {
        Text(
            text = "$currentMatch/$matchCount",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.widthIn(min = 38.dp),
            textAlign = TextAlign.Center,
        )
        IconButton(
            onClick = onPrevious,
            enabled = matchCount > 0,
            modifier = Modifier.size(38.dp),
        ) {
            Icon(
                Icons.Rounded.KeyboardArrowUp,
                contentDescription = "Previous match",
                tint = if (matchCount > 0) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.38f)
                },
            )
        }
        IconButton(
            onClick = onNext,
            enabled = matchCount > 0,
            modifier = Modifier.size(38.dp),
        ) {
            Icon(
                Icons.Rounded.KeyboardArrowDown,
                contentDescription = "Next match",
                tint = if (matchCount > 0) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.38f)
                },
            )
        }
    }
}

@Composable
private fun GlobalBanners(
    errorMessage: String?,
    statusMessage: String,
    transparencyWarnings: List<String>,
    transparencyResetAvailable: Boolean,
    onResetTransparency: () -> Unit,
    showTransparencyWarning: Boolean,
    enhancedVisuals: Boolean,
) {
    val enterDuration = if (enhancedVisuals) 180 else 0
    val expandDuration = if (enhancedVisuals) 220 else 0
    val exitDuration = if (enhancedVisuals) 140 else 0
    val shrinkDuration = if (enhancedVisuals) 180 else 0
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        AnimatedVisibility(
            visible = errorMessage != null,
            enter = fadeIn(tween(enterDuration)) + expandVertically(tween(expandDuration, easing = FastOutSlowInEasing)),
            exit = fadeOut(tween(exitDuration)) + shrinkVertically(tween(shrinkDuration)),
        ) {
            errorMessage?.let {
                StatusBanner(message = it, tone = BannerTone.Warning)
            }
        }

        AnimatedVisibility(
            visible = showTransparencyWarning && transparencyWarnings.isNotEmpty(),
            enter = fadeIn(tween(enterDuration)) + expandVertically(tween(expandDuration, easing = FastOutSlowInEasing)),
            exit = fadeOut(tween(exitDuration)) + shrinkVertically(tween(shrinkDuration)),
        ) {
            if (showTransparencyWarning && transparencyWarnings.isNotEmpty()) {
                StatusBanner(
                    message = transparencyWarnings.first(),
                    tone = BannerTone.Warning,
                    actionLabel = if (transparencyResetAvailable) "Reset trust" else null,
                    onAction = if (transparencyResetAvailable) onResetTransparency else null,
                )
            }
        }

        AnimatedVisibility(
            visible = statusMessage != DefaultStatusMessage && errorMessage == null,
            enter = fadeIn(tween(enterDuration)) + expandVertically(tween(expandDuration, easing = FastOutSlowInEasing)),
            exit = fadeOut(tween(exitDuration)) + shrinkVertically(tween(shrinkDuration)),
        ) {
            if (statusMessage != DefaultStatusMessage && errorMessage == null) {
                StatusBanner(message = statusMessage, tone = BannerTone.Info)
            }
        }
    }
}

@Composable
private fun ChatsScreen(
    state: AppUiState,
    viewModel: NotrusViewModel,
    activity: FragmentActivity,
    enhancedVisuals: Boolean,
    chatQuery: String,
    onChatQueryChange: (String) -> Unit,
    onShowContacts: () -> Unit,
    onShowArchived: () -> Unit,
    onAttachFiles: () -> Unit,
    onSaveAttachment: (String, SecureAttachmentReference) -> Unit,
    onStartVoiceCall: (String) -> Unit,
    onAcceptCall: () -> Unit,
    onOpenAppSettings: () -> Unit,
    wideLayout: Boolean,
    messageSearchQuery: String,
    activeSearchMessageId: String?,
) {
    val filteredThreads = remember(state.threads, chatQuery, state.currentIdentity?.id) {
        val query = chatQuery.trim().lowercase()
        if (query.isBlank()) {
            state.threads
        } else {
            state.threads.filter { thread ->
                thread.title.lowercase().contains(query) ||
                    participantsSummary(thread, state.currentIdentity?.id).lowercase().contains(query) ||
                    thread.messages.any { message ->
                        message.body.lowercase().contains(query) ||
                            message.senderName.lowercase().contains(query) ||
                            message.createdAt.lowercase().contains(query)
                    }
            }
        }
    }
    val selectedThread = state.selectedThread

    if (wideLayout) {
        Row(
            modifier = Modifier.fillMaxSize(),
        ) {
            ChatListPane(
                state = state,
                enhancedVisuals = enhancedVisuals,
                threads = filteredThreads,
                chatQuery = chatQuery,
                onChatQueryChange = onChatQueryChange,
                onThreadClick = viewModel::selectThread,
                onShowContacts = onShowContacts,
                onShowArchived = onShowArchived,
                modifier = Modifier
                    .width(360.dp)
                    .fillMaxHeight(),
            )
            HorizontalDivider(
                modifier = Modifier
                    .fillMaxHeight()
                    .width(1.dp),
                color = MaterialTheme.colorScheme.outline.copy(alpha = 0.32f),
            )
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxHeight(),
            ) {
                val activeThread = state.threads.firstOrNull { it.id == selectedThread?.id }
                if (activeThread == null) {
                    EmptyState(
                        title = "Choose a conversation",
                        body = "Search contacts or pick an existing chat to start messaging from Android.",
                        actionLabel = "Open contacts",
                        onAction = onShowContacts,
                    )
                } else {
                    key(activeThread.id) {
                        ConversationPane(
                            state = state,
                            thread = activeThread,
                            activity = activity,
                            viewModel = viewModel,
                            enhancedVisuals = enhancedVisuals,
                            onAttachFiles = onAttachFiles,
                            onSaveAttachment = onSaveAttachment,
                            onStartVoiceCall = onStartVoiceCall,
                            onAcceptCall = onAcceptCall,
                            onOpenAppSettings = onOpenAppSettings,
                            wideLayout = true,
                            messageSearchQuery = messageSearchQuery,
                            activeSearchMessageId = activeSearchMessageId,
                        )
                    }
                }
            }
        }
    } else {
        AnimatedContent(
            targetState = selectedThread?.id,
            transitionSpec = {
                val enterDuration = if (enhancedVisuals) 210 else 0
                val exitDuration = if (enhancedVisuals) 170 else 0
                val enteringDetail = targetState != null
                val direction = if (enteringDetail) 1 else -1
                (fadeIn(tween(enterDuration, easing = FastOutSlowInEasing)) +
                    slideInHorizontally(tween(enterDuration, easing = FastOutSlowInEasing)) { width -> direction * width / 10 }) togetherWith
                    (fadeOut(tween(exitDuration)) +
                        slideOutHorizontally(tween(exitDuration, easing = FastOutSlowInEasing)) { width -> -direction * width / 12 })
            },
            label = "mobile-chat-open",
        ) { selectedThreadId ->
            val activeThread = state.threads.firstOrNull { it.id == selectedThreadId }
            if (activeThread != null) {
                key(activeThread.id) {
                    ConversationPane(
                        state = state,
                        thread = activeThread,
                        activity = activity,
                        viewModel = viewModel,
                        enhancedVisuals = enhancedVisuals,
                        onAttachFiles = onAttachFiles,
                        onSaveAttachment = onSaveAttachment,
                        onStartVoiceCall = onStartVoiceCall,
                        onAcceptCall = onAcceptCall,
                        onOpenAppSettings = onOpenAppSettings,
                        wideLayout = false,
                        messageSearchQuery = messageSearchQuery,
                        activeSearchMessageId = activeSearchMessageId,
                    )
                }
            } else {
                ChatListPane(
                    state = state,
                    enhancedVisuals = enhancedVisuals,
                    threads = filteredThreads,
                    chatQuery = chatQuery,
                    onChatQueryChange = onChatQueryChange,
                    onThreadClick = viewModel::selectThread,
                    onShowContacts = onShowContacts,
                    onShowArchived = onShowArchived,
                    modifier = Modifier.fillMaxSize(),
                )
            }
        }
    }
}

@Composable
private fun ChatListPane(
    state: AppUiState,
    enhancedVisuals: Boolean,
    threads: List<ConversationThread>,
    chatQuery: String,
    onChatQueryChange: (String) -> Unit,
    onThreadClick: (String) -> Unit,
    onShowContacts: () -> Unit,
    onShowArchived: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val listState = rememberLazyListState()
    LazyColumn(
        modifier = modifier,
        state = listState,
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            CurrentIdentityStrip(state = state, enhancedVisuals = enhancedVisuals)
        }

        item {
            CompactSearchField(
                value = chatQuery,
                onValueChange = onChatQueryChange,
                modifier = Modifier.fillMaxWidth(),
            )
        }

        if (state.archivedThreads.isNotEmpty()) {
            item {
                FilledTonalButton(
                    onClick = onShowArchived,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(18.dp),
                ) {
                    Icon(Icons.Rounded.Lock, contentDescription = null)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text("${state.archivedThreads.size} archived chat${if (state.archivedThreads.size == 1) "" else "s"}")
                }
            }
        }

        if (threads.isEmpty()) {
            item {
                EmptyStateCard(
                    title = if (chatQuery.isBlank()) "No conversations yet" else "No matching conversations",
                    body = if (chatQuery.isBlank()) {
                        "Start by searching for a contact and opening a direct chat."
                    } else {
                        "Try a different name or clear the chat search."
                    },
                    actionLabel = if (chatQuery.isBlank()) "Find contacts" else null,
                    onAction = if (chatQuery.isBlank()) onShowContacts else null,
                )
            }
        } else {
            items(threads, key = { it.id }) { thread ->
                ThreadListRow(
                    thread = thread,
                    enhancedVisuals = enhancedVisuals,
                    selected = thread.id == state.selectedThreadId,
                    currentUserId = state.currentIdentity?.id,
                    onClick = { onThreadClick(thread.id) },
                )
            }
        }
    }
}

@Composable
private fun CompactSearchField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val textStyle = MaterialTheme.typography.bodyMedium.copy(color = MaterialTheme.colorScheme.onSurface)
    Surface(
        modifier = modifier
            .height(44.dp)
            .clip(RoundedCornerShape(22.dp)),
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.62f),
        tonalElevation = 0.dp,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.10f)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(start = 14.dp, end = if (value.isBlank()) 14.dp else 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Icon(
                Icons.Rounded.Search,
                contentDescription = null,
                modifier = Modifier.size(18.dp),
                tint = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.72f),
            )
            BasicTextField(
                value = value,
                onValueChange = onValueChange,
                modifier = Modifier.weight(1f),
                singleLine = true,
                textStyle = textStyle,
                cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                decorationBox = { innerTextField ->
                    Box(contentAlignment = Alignment.CenterStart) {
                        if (value.isBlank()) {
                            Text(
                                text = "Search chats",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.70f),
                                maxLines = 1,
                            )
                        }
                        innerTextField()
                    }
                },
            )
            if (value.isNotBlank()) {
                IconButton(
                    onClick = { onValueChange("") },
                    modifier = Modifier.size(36.dp),
                ) {
                    Icon(
                        Icons.Rounded.Close,
                        contentDescription = "Clear search",
                        modifier = Modifier.size(18.dp),
                    )
                }
            }
        }
    }
}

@Composable
private fun CallsScreen(
    state: AppUiState,
    enhancedVisuals: Boolean,
    onOpenChat: (String, String?) -> Unit,
    onStartVoiceCall: (String) -> Unit,
    onDismissCall: () -> Unit,
    onEndCall: () -> Unit,
) {
    val rows = remember(state.threads, state.archivedThreads, state.currentIdentity?.id) {
        callHistoryRows(state)
    }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            SectionHeader(
                title = "Calls",
                subtitle = "Voice call signaling, missed calls, and recent call activity.",
            )
        }

        state.activeCall?.let { call ->
            item(key = "active-call-${call.callId}") {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RowShape,
                    color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.72f),
                    tonalElevation = 0.dp,
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Icon(Icons.Rounded.Call, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                text = call.remoteName,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = callPhaseLabel(call),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.76f),
                            )
                        }
                        TextButton(onClick = { onOpenChat(call.threadId, call.remoteUserId) }) {
                            Text("Open")
                        }
                        TextButton(onClick = if (call.phase in setOf(CallPhase.Ended, CallPhase.Failed, CallPhase.TimedOut, CallPhase.PermissionDenied)) onDismissCall else onEndCall) {
                            Text(if (call.phase in setOf(CallPhase.Ended, CallPhase.Failed, CallPhase.TimedOut, CallPhase.PermissionDenied)) "Dismiss" else "End")
                        }
                    }
                }
            }
        }

        if (rows.isEmpty()) {
            item {
                EmptyStateCard(
                    title = "No call history yet",
                    body = "Recent incoming, outgoing, missed, failed, and ended calls will appear here.",
                )
            }
        } else {
            items(rows, key = { it.id }) { row ->
                CallHistoryRow(
                    row = row,
                    enhancedVisuals = enhancedVisuals,
                    onOpenChat = { onOpenChat(row.thread.id, row.call.remoteUserId) },
                    onStartVoiceCall = { onStartVoiceCall(row.thread.id) },
                )
            }
        }
    }
}

@Composable
private fun CallHistoryRow(
    row: CallHistoryUiRow,
    enhancedVisuals: Boolean,
    onOpenChat: () -> Unit,
    onStartVoiceCall: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RowShape,
        color = if (enhancedVisuals) {
            MaterialTheme.colorScheme.surface.copy(alpha = 0.78f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        tonalElevation = 0.dp,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.16f)),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable(onClick = onOpenChat)
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(
                imageVector = if (row.failed) Icons.Rounded.CallEnd else Icons.Rounded.Call,
                contentDescription = null,
                tint = if (row.failed) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(26.dp),
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = row.remoteName,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = row.title,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = row.subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.74f),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            FilledTonalButton(
                onClick = onStartVoiceCall,
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(Icons.Rounded.Call, contentDescription = null)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Call")
            }
        }
    }
}

private fun callHistoryRows(state: AppUiState): List<CallHistoryUiRow> {
    val currentUserId = state.currentIdentity?.id
    val latestCalls = linkedMapOf<String, Pair<ConversationThread, CachedCallState>>()
    (state.threads + state.archivedThreads).forEach { thread ->
        state.threadRecords[thread.id]?.callHistory.orEmpty().forEach { (callId, cached) ->
            val existing = latestCalls[callId]
            if (existing == null || existing.second.createdAt < cached.createdAt) {
                latestCalls[callId] = thread to cached
            }
        }
        thread.callSignals.forEach { signal ->
            val incoming = signal.senderId != currentUserId
            val remote = thread.participants.firstOrNull { participant ->
                if (incoming) participant.id == signal.senderId else participant.id != currentUserId
            }
            val cached = CachedCallState(
                callId = signal.callId,
                createdAt = signal.createdAt,
                kind = signal.kind,
                remoteName = remote?.let { it.displayName.ifBlank { it.username } },
                remoteUserId = remote?.id,
                senderId = signal.senderId,
                threadId = thread.id,
            )
            val existing = latestCalls[signal.callId]
            if (existing == null || existing.second.createdAt < cached.createdAt) {
                latestCalls[signal.callId] = thread to cached
            }
        }
    }
    return latestCalls.values
        .map { (thread, call) ->
            val incoming = call.senderId != currentUserId
            val remoteName = call.remoteName ?: thread.title
            val title = callHistoryTitle(call.kind, incoming)
            CallHistoryUiRow(
                id = "${thread.id}-${call.callId}",
                thread = thread,
                call = call,
                remoteName = remoteName,
                title = title,
                subtitle = formatConversationTimestamp(call.createdAt),
                incoming = incoming,
                failed = call.kind == "call-error" || call.kind == "call-timeout" || call.kind == "call-missed",
            )
        }
        .sortedByDescending { it.call.createdAt }
}

private fun callHistoryTitle(kind: String, incoming: Boolean): String =
    when (kind) {
        "call-offer" -> if (incoming) "Incoming voice call" else "Outgoing voice call"
        "call-answer", "call-accepted" -> "Connected call"
        "call-rejected" -> if (incoming) "Declined call" else "Call declined"
        "call-busy" -> "Busy"
        "call-timeout", "call-missed" -> if (incoming) "Missed call" else "Unanswered call"
        "call-ended" -> "Ended call"
        "call-error" -> "Failed call"
        else -> kind.replace('-', ' ').replaceFirstChar {
            if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString()
        }
    }

@Composable
private fun ArchivedChatsScreen(
    state: AppUiState,
    viewModel: NotrusViewModel,
    enhancedVisuals: Boolean,
) {
    val hapticView = LocalView.current
    fun haptic(type: NotrusHaptic = NotrusHaptic.Light) {
        hapticView.performNotrusHaptic(state.hapticFeedbackEnabled, type)
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            SectionHeader(
                title = "Archived chats",
                subtitle = "Archived conversations stay out of Chats. Restore them before sending again.",
            )
        }

        if (state.archivedThreads.isEmpty()) {
            item {
                EmptyStateCard(
                    title = "No archived chats",
                    body = "Use Hide chat or Delete local history to move a conversation here without breaking future messaging.",
                )
            }
        } else {
            items(state.archivedThreads, key = { it.id }) { thread ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RowShape,
                    color = if (enhancedVisuals) {
                        MaterialTheme.colorScheme.surface.copy(alpha = 0.74f)
                    } else {
                        MaterialTheme.colorScheme.surface
                    },
                    tonalElevation = 0.dp,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.18f)),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        ThreadListRow(
                            thread = thread,
                            enhancedVisuals = enhancedVisuals,
                            selected = false,
                            currentUserId = state.currentIdentity?.id,
                            onClick = {
                                haptic(NotrusHaptic.Success)
                                viewModel.restoreConversation(thread.id)
                            },
                        )
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            FilledTonalButton(onClick = {
                                haptic(NotrusHaptic.Success)
                                viewModel.restoreConversation(thread.id)
                            }) {
                                Text("Restore")
                            }
                            TextButton(onClick = {
                                haptic()
                                viewModel.toggleConversationMuted(thread.id)
                            }) {
                                Text(if (thread.muted) "Unmute" else "Mute")
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ConversationPane(
    state: AppUiState,
    thread: ConversationThread,
    activity: FragmentActivity,
    viewModel: NotrusViewModel,
    enhancedVisuals: Boolean,
    onAttachFiles: () -> Unit,
    onSaveAttachment: (String, SecureAttachmentReference) -> Unit,
    onStartVoiceCall: (String) -> Unit,
    onAcceptCall: () -> Unit,
    onOpenAppSettings: () -> Unit,
    wideLayout: Boolean,
    messageSearchQuery: String,
    activeSearchMessageId: String?,
) {
    val messageListState = rememberSaveable(thread.id, saver = LazyListState.Saver) {
        LazyListState(firstVisibleItemIndex = thread.messages.lastIndex.coerceAtLeast(0))
    }
    val hapticView = LocalView.current
    fun haptic(type: NotrusHaptic = NotrusHaptic.Light) {
        hapticView.performNotrusHaptic(state.hapticFeedbackEnabled, type)
    }
    val canSend = thread.supported && (state.draftText.isNotBlank() || state.pendingAttachments.isNotEmpty()) && !state.isBusy

    val latestMessageId = thread.messages.lastOrNull()?.id
    var lastAutoScrollMessageId by rememberSaveable(thread.id) { mutableStateOf<String?>(null) }

    LaunchedEffect(thread.id, latestMessageId, messageSearchQuery) {
        if (thread.messages.isNotEmpty() && messageSearchQuery.isBlank()) {
            val targetIndex = thread.messages.lastIndex
            val latestMessage = thread.messages.last()
            val visibleItems = messageListState.layoutInfo.visibleItemsInfo
            val lastVisibleIndex = visibleItems.lastOrNull()?.index ?: targetIndex
            val nearBottom = lastVisibleIndex >= (messageListState.layoutInfo.totalItemsCount - 3).coerceAtLeast(0)
            val firstOpen = lastAutoScrollMessageId == null
            val ownOutgoing = latestMessage.senderId == state.currentIdentity?.id
            if (!firstOpen && !ownOutgoing && !nearBottom) {
                lastAutoScrollMessageId = latestMessageId
                return@LaunchedEffect
            }
            delay(MessageAutoScrollDelayMs)
            if (firstOpen || kotlin.math.abs(targetIndex - messageListState.firstVisibleItemIndex) > 24) {
                messageListState.scrollToItem(targetIndex)
            } else {
                messageListState.animateScrollToItem(targetIndex)
            }
            lastAutoScrollMessageId = latestMessageId
        }
    }

    LaunchedEffect(activeSearchMessageId) {
        val index = thread.messages.indexOfFirst { it.id == activeSearchMessageId }
        if (index >= 0) {
            messageListState.animateScrollToItem(index)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        if (wideLayout) {
            ConversationHeader(
                thread = thread,
                state = state,
                hapticsEnabled = state.hapticFeedbackEnabled,
                onStartVoiceCall = { onStartVoiceCall(thread.id) },
                onHideConversation = { viewModel.hideConversation(thread.id) },
                onDeleteConversationHistory = { viewModel.deleteConversationHistory(thread.id) },
                onResetConversationSession = { viewModel.resetConversationSession(thread.id) },
                onToggleConversationMuted = { viewModel.toggleConversationMuted(thread.id) },
            )
        }

        AnimatedVisibility(
            visible = thread.warning != null,
            enter = fadeIn(tween(180)) + expandVertically(tween(220, easing = FastOutSlowInEasing)),
            exit = fadeOut(tween(140)) + shrinkVertically(tween(180)),
        ) {
            thread.warning?.let {
                StatusBanner(
                    message = it,
                    tone = BannerTone.Warning,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                )
            }
        }

        if (thread.messages.isEmpty()) {
            Box(modifier = Modifier.weight(1f)) {
                EmptyState(
                    title = "No messages yet",
                    body = "This conversation is ready. Send the first encrypted message from Android.",
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier.weight(1f),
                state = messageListState,
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                items(
                    items = thread.messages,
                    key = { message -> message.id },
                    contentType = { message -> message.status },
                ) { message ->
                    MessageBubble(
                        message = message,
                        enhancedVisuals = enhancedVisuals,
                        isLocal = message.senderId == state.currentIdentity?.id,
                        searchQuery = messageSearchQuery,
                        searchMatchActive = message.id == activeSearchMessageId,
                        showReadReceipts = state.showReadReceiptsFromOthers,
                        hapticsEnabled = state.hapticFeedbackEnabled,
                        onSaveAttachment = { reference ->
                            haptic()
                            onSaveAttachment(thread.id, reference)
                        },
                        onDeleteMessage = {
                            viewModel.deleteMessageLocally(thread.id, message.id)
                        },
                        onDeleteForEveryone = {
                            viewModel.deleteMessageForEveryone(activity, thread.id, message.id)
                        },
                        onEditMessage = { updatedBody ->
                            viewModel.editMessage(activity, thread.id, message.id, updatedBody)
                        },
                    )
                }
            }
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                AnimatedVisibility(
                    visible = state.pendingAttachments.isNotEmpty(),
                    enter = fadeIn(tween(160)) + expandVertically(tween(180, easing = FastOutSlowInEasing)),
                    exit = fadeOut(tween(120)) + shrinkVertically(tween(180, easing = FastOutSlowInEasing)),
                ) {
                    if (state.pendingAttachments.isNotEmpty()) {
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "Pending attachments (${state.pendingAttachments.size})",
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                state.pendingAttachments.forEach { draft ->
                                    FilterChip(
                                        selected = false,
                                        onClick = {
                                            haptic()
                                            viewModel.removePendingAttachment(draft.id)
                                        },
                                        label = {
                                            Text(
                                                text = draft.fileName,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        },
                                        leadingIcon = {
                                            Icon(
                                                imageVector = Icons.Rounded.Close,
                                                contentDescription = "Remove attachment",
                                            )
                                        },
                                        enabled = !state.isBusy,
                                    )
                                }
                            }
                        }
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.Bottom,
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    OutlinedTextField(
                        value = state.draftText,
                        onValueChange = viewModel::updateDraftText,
                        modifier = Modifier.weight(1f),
                        placeholder = { Text("Message") },
                        minLines = 1,
                        maxLines = 4,
                        enabled = thread.supported,
                        shape = RoundedCornerShape(26.dp),
                    )
                    OutlinedIconButton(
                        onClick = {
                            haptic()
                            onAttachFiles()
                        },
                        enabled = thread.supported && !state.isBusy,
                    ) {
                        Icon(Icons.Rounded.AttachFile, contentDescription = "Attach files")
                    }
                    FilledIconButton(
                        onClick = {
                            haptic(NotrusHaptic.Success)
                            viewModel.sendSelectedMessage(activity)
                        },
                        enabled = canSend,
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.Send, contentDescription = "Send")
                    }
                }
            }
        }
    }
}

@Composable
private fun ConversationHeader(
    thread: ConversationThread,
    state: AppUiState,
    hapticsEnabled: Boolean,
    onStartVoiceCall: () -> Unit,
    onHideConversation: () -> Unit,
    onDeleteConversationHistory: () -> Unit,
    onResetConversationSession: () -> Unit,
    onToggleConversationMuted: () -> Unit,
) {
    val hapticView = LocalView.current
    fun haptic(type: NotrusHaptic = NotrusHaptic.Light) {
        hapticView.performNotrusHaptic(hapticsEnabled, type)
    }
    var conversationInfoOpen by rememberSaveable(thread.id) { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text(
            text = thread.title.ifBlank { "Conversation" },
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.onBackground,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        Text(
            text = participantsSummary(thread, state.currentIdentity?.id),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                InlineStatusBadge(
                    label = if (thread.supported) "Ready" else "Read only",
                    tone = if (thread.supported) successTone() else MaterialTheme.colorScheme.tertiary,
                )
            }
            var actionsExpanded by remember { mutableStateOf(false) }
            val callsHealth = state.relayHealth?.calls
            val callAvailable = state.callsEnabled &&
                callsHealth?.let { it.signalingEnabled == true && it.voiceEnabled == true } == true &&
                thread.participantIds.size == 2 &&
                state.activeCall == null
            IconButton(
                onClick = {
                    haptic(NotrusHaptic.Medium)
                    onStartVoiceCall()
                },
                enabled = callAvailable,
            ) {
                Icon(
                    Icons.Rounded.Call,
                    contentDescription = "Start voice call",
                    tint = if (callAvailable) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Box {
                IconButton(onClick = {
                    haptic(NotrusHaptic.Medium)
                    actionsExpanded = true
                }) {
                    Icon(Icons.Rounded.MoreVert, contentDescription = "Conversation actions")
                }
                    DropdownMenu(
                        expanded = actionsExpanded,
                        onDismissRequest = { actionsExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("Archive chat") },
                            onClick = {
                                haptic(NotrusHaptic.Success)
                                actionsExpanded = false
                                onHideConversation()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Conversation info") },
                            leadingIcon = { Icon(Icons.Rounded.Info, contentDescription = null) },
                            onClick = {
                                haptic()
                                actionsExpanded = false
                                conversationInfoOpen = true
                            },
                        )
                        DropdownMenuItem(
                            text = { Text(if (thread.muted) "Unmute notifications" else "Mute notifications") },
                            onClick = {
                                haptic()
                                actionsExpanded = false
                                onToggleConversationMuted()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Delete local history") },
                            leadingIcon = { Icon(Icons.Rounded.Delete, contentDescription = null) },
                            onClick = {
                                haptic(NotrusHaptic.Warning)
                                actionsExpanded = false
                                onDeleteConversationHistory()
                            },
                        )
                        DropdownMenuItem(
                            text = { Text("Reset secure session") },
                            leadingIcon = { Icon(Icons.Rounded.Security, contentDescription = null) },
                            onClick = {
                                haptic(NotrusHaptic.Warning)
                                actionsExpanded = false
                                onResetConversationSession()
                            },
                        )
                    }
            }
        }
    }

    if (conversationInfoOpen) {
        AlertDialog(
            onDismissRequest = { conversationInfoOpen = false },
            title = { Text("Conversation info") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    DetailLine(label = "Protocol", value = thread.protocolLabel)
                    DetailLine(label = "Transport", value = thread.protocol)
                    DetailLine(label = "Participants", value = thread.participants.size.toString())
                    DetailLine(label = "Local access", value = if (thread.supported) "Can decrypt and send" else "Read only")
                    DetailLine(label = "Notifications", value = if (thread.muted) "Muted" else "Enabled")
                }
            },
            confirmButton = {
                TextButton(onClick = { conversationInfoOpen = false }) {
                    Text("Done")
                }
            },
        )
    }
}

@Composable
private fun CallControlPanel(
    call: ActiveCallState,
    hapticsEnabled: Boolean,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
    onEnd: () -> Unit,
    onDismiss: () -> Unit,
    onOpenAppSettings: () -> Unit,
    onToggleMute: () -> Unit,
    onToggleSpeaker: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val hapticView = LocalView.current
    fun haptic(type: NotrusHaptic = NotrusHaptic.Light) {
        hapticView.performNotrusHaptic(hapticsEnabled, type)
    }
    val permissionBlocked = call.phase == CallPhase.PermissionDenied || call.phase == CallPhase.RequestingPermission
    val terminal = call.phase == CallPhase.Ended || call.phase == CallPhase.Failed || call.phase == CallPhase.TimedOut
    val durationLabel = rememberCallDurationLabel(call)
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.88f),
        tonalElevation = 2.dp,
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Surface(
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(42.dp),
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            Icons.Rounded.Call,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onPrimary,
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        text = callPhaseLabel(call),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                    Text(
                        text = call.remoteName,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.82f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    durationLabel?.let {
                        Text(
                            text = it,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.82f),
                        )
                    }
                }
                InlineStatusBadge(
                    label = if (call.direction == CallDirection.Incoming) "Incoming" else "Outgoing",
                    tone = MaterialTheme.colorScheme.primary,
                )
            }

            Text(
                text = "${call.routingStatus} ${call.mediaStatus}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onPrimaryContainer.copy(alpha = 0.78f),
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                if (permissionBlocked) {
                    TextButton(
                        onClick = {
                            haptic()
                            onOpenAppSettings()
                        },
                    ) {
                        Icon(Icons.Rounded.Settings, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Open settings")
                    }
                    TextButton(
                        onClick = {
                            haptic()
                            onDismiss()
                        },
                    ) {
                        Icon(Icons.Rounded.Close, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Close")
                    }
                } else if (call.phase == CallPhase.Incoming) {
                    FilledTonalButton(
                        onClick = {
                            haptic(NotrusHaptic.Success)
                            onAccept()
                        },
                    ) {
                        Icon(Icons.Rounded.Call, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Answer")
                    }
                    Button(
                        onClick = {
                            haptic(NotrusHaptic.Warning)
                            onDecline()
                        },
                    ) {
                        Icon(Icons.Rounded.CallEnd, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Decline")
                    }
                } else if (terminal) {
                    TextButton(
                        onClick = {
                            haptic()
                            onDismiss()
                        },
                    ) {
                        Icon(Icons.Rounded.Close, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("Dismiss")
                    }
                } else {
                    OutlinedIconButton(
                        onClick = {
                            haptic()
                            onToggleMute()
                        },
                    ) {
                        Icon(if (call.muted) Icons.Rounded.MicOff else Icons.Rounded.Mic, contentDescription = "Toggle mute")
                    }
                    OutlinedIconButton(
                        onClick = {
                            haptic()
                            onToggleSpeaker()
                        },
                    ) {
                        Icon(
                            Icons.AutoMirrored.Rounded.VolumeUp,
                            contentDescription = "Toggle speaker",
                            tint = if (call.speakerEnabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    Button(
                        onClick = {
                            haptic(NotrusHaptic.Warning)
                            onEnd()
                        },
                    ) {
                        Icon(Icons.Rounded.CallEnd, contentDescription = null)
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("End")
                    }
                }
            }
        }
    }
}

private fun callPhaseLabel(call: ActiveCallState): String =
    when (call.phase) {
        CallPhase.RequestingPermission -> "Microphone permission required"
        CallPhase.PermissionDenied -> "Microphone permission required"
        CallPhase.Incoming -> "Incoming encrypted voice call"
        CallPhase.Calling -> "Starting encrypted voice call"
        CallPhase.Ringing -> "Ringing"
        CallPhase.Connecting -> "Connecting media"
        CallPhase.SignalingReady -> "Connected"
        CallPhase.Ended -> "Call ended"
        CallPhase.Failed -> "Call failed"
        CallPhase.TimedOut -> "Call timed out"
    }

@Composable
private fun rememberCallDurationLabel(call: ActiveCallState): String? {
    var tick by remember(call.connectedAt, call.phase) { mutableStateOf(0) }
    LaunchedEffect(call.connectedAt, call.phase) {
        tick = 0
        while (call.phase == CallPhase.SignalingReady && call.connectedAt != null) {
            delay(1_000L)
            tick += 1
        }
    }
    return remember(call.connectedAt, call.phase, tick) {
        callDurationLabel(call, now = Instant.now())
    }
}

private fun callDurationLabel(call: ActiveCallState, now: Instant): String? {
    if (call.phase != CallPhase.SignalingReady || call.connectedAt == null) {
        return null
    }
    val connectedAt = runCatching { Instant.parse(call.connectedAt) }.getOrNull() ?: return null
    val elapsed = java.time.Duration.between(connectedAt, now).seconds.coerceAtLeast(0)
    val hours = elapsed / 3_600
    val minutes = (elapsed % 3_600) / 60
    val seconds = elapsed % 60
    return if (hours > 0) {
        "%d:%02d:%02d".format(hours, minutes, seconds)
    } else {
        "%d:%02d".format(minutes, seconds)
    }
}

@Composable
private fun FullscreenCallOverlay(
    call: ActiveCallState,
    hapticsEnabled: Boolean,
    onMinimize: () -> Unit,
    onOpenChat: () -> Unit,
    onAccept: () -> Unit,
    onDecline: () -> Unit,
    onEnd: () -> Unit,
    onDismiss: () -> Unit,
    onToggleMute: () -> Unit,
    onToggleSpeaker: () -> Unit,
    onOpenAppSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val hapticView = LocalView.current
    val terminal = call.phase == CallPhase.Ended || call.phase == CallPhase.Failed || call.phase == CallPhase.TimedOut
    val permissionBlocked = call.phase == CallPhase.PermissionDenied
    val durationLabel = rememberCallDurationLabel(call)
    Surface(
        modifier = modifier,
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 8.dp,
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(screenBackgroundBrush())
                .statusBarsPadding()
                .navigationBarsPadding()
                .padding(22.dp),
        ) {
            Row(
                modifier = Modifier.align(Alignment.TopEnd),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedIconButton(onClick = onMinimize) {
                    Icon(Icons.Rounded.KeyboardArrowDown, contentDescription = "Minimize call")
                }
                OutlinedIconButton(
                    onClick = {
                        if (terminal || permissionBlocked) {
                            onDismiss()
                        } else {
                            onMinimize()
                        }
                    },
                ) {
                    Icon(Icons.Rounded.Close, contentDescription = "Close call screen")
                }
            }

            Column(
                modifier = Modifier
                    .align(Alignment.Center)
                    .widthIn(max = 560.dp)
                    .fillMaxWidth(),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(18.dp),
            ) {
                Surface(
                    shape = CircleShape,
                    color = if (permissionBlocked || call.phase == CallPhase.Failed) {
                        MaterialTheme.colorScheme.errorContainer
                    } else {
                        MaterialTheme.colorScheme.primaryContainer
                    },
                    modifier = Modifier.size(104.dp),
                ) {
                    Icon(
                        imageVector = if (permissionBlocked) Icons.Rounded.MicOff else Icons.Rounded.Call,
                        contentDescription = null,
                        modifier = Modifier.padding(26.dp),
                        tint = if (permissionBlocked || call.phase == CallPhase.Failed) {
                            MaterialTheme.colorScheme.onErrorContainer
                        } else {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        },
                    )
                }

                Text(
                    text = call.remoteName,
                    style = MaterialTheme.typography.headlineMedium,
                    textAlign = TextAlign.Center,
                )
                Text(
                    text = callPhaseLabel(call),
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )
                durationLabel?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.headlineSmall,
                        textAlign = TextAlign.Center,
                    )
                }
                Text(
                    text = "${call.routingStatus} ${call.mediaStatus}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    textAlign = TextAlign.Center,
                )

                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    FilterChip(selected = call.direction == CallDirection.Incoming, onClick = {}, label = { Text(if (call.direction == CallDirection.Incoming) "Incoming" else "Outgoing") })
                    FilterChip(selected = true, onClick = {}, label = { Text("Encrypted signaling") })
                    FilterChip(selected = false, onClick = onOpenChat, label = { Text("Open chat") })
                }

                when {
                    call.phase == CallPhase.Incoming -> {
                        Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                            Button(
                                onClick = {
                                    hapticView.performNotrusHaptic(hapticsEnabled, NotrusHaptic.Success)
                                    onAccept()
                                },
                                shape = RoundedCornerShape(20.dp),
                            ) {
                                Icon(Icons.Rounded.Call, contentDescription = null)
                                Spacer(modifier = Modifier.width(10.dp))
                                Text("Answer")
                            }
                            FilledTonalButton(
                                onClick = {
                                    hapticView.performNotrusHaptic(hapticsEnabled, NotrusHaptic.Warning)
                                    onDecline()
                                },
                                shape = RoundedCornerShape(20.dp),
                            ) {
                                Icon(Icons.Rounded.CallEnd, contentDescription = null)
                                Spacer(modifier = Modifier.width(10.dp))
                                Text("Decline")
                            }
                        }
                    }

                    permissionBlocked -> {
                        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(10.dp)) {
                            Button(onClick = onOpenAppSettings, shape = RoundedCornerShape(20.dp)) {
                                Icon(Icons.Rounded.Settings, contentDescription = null)
                                Spacer(modifier = Modifier.width(10.dp))
                                Text("Open app settings")
                            }
                            TextButton(onClick = onDismiss) {
                                Text("Close call")
                            }
                        }
                    }

                    terminal -> {
                        Button(onClick = onDismiss, shape = RoundedCornerShape(20.dp)) {
                            Icon(Icons.Rounded.Close, contentDescription = null)
                            Spacer(modifier = Modifier.width(10.dp))
                            Text("Dismiss")
                        }
                    }

                    else -> {
                        Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
                            FilledIconButton(
                                onClick = {
                                    hapticView.performNotrusHaptic(hapticsEnabled, NotrusHaptic.Light)
                                    onToggleMute()
                                },
                                modifier = Modifier.size(58.dp),
                            ) {
                                Icon(if (call.muted) Icons.Rounded.MicOff else Icons.Rounded.Mic, contentDescription = if (call.muted) "Unmute" else "Mute")
                            }
                            FilledIconButton(
                                onClick = {
                                    hapticView.performNotrusHaptic(hapticsEnabled, NotrusHaptic.Light)
                                    onToggleSpeaker()
                                },
                                modifier = Modifier.size(58.dp),
                            ) {
                                Icon(Icons.AutoMirrored.Rounded.VolumeUp, contentDescription = if (call.speakerEnabled) "Disable speaker" else "Enable speaker")
                            }
                            FilledIconButton(
                                onClick = {
                                    hapticView.performNotrusHaptic(hapticsEnabled, NotrusHaptic.Warning)
                                    onEnd()
                                },
                                modifier = Modifier.size(64.dp),
                            ) {
                                Icon(Icons.Rounded.CallEnd, contentDescription = "End call", tint = MaterialTheme.colorScheme.error)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun CompactCallPill(
    call: ActiveCallState,
    hapticsEnabled: Boolean,
    onExpand: () -> Unit,
    onEnd: () -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val hapticView = LocalView.current
    val terminal = call.phase == CallPhase.Ended || call.phase == CallPhase.Failed || call.phase == CallPhase.TimedOut || call.phase == CallPhase.PermissionDenied
    val durationLabel = rememberCallDurationLabel(call)
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .widthIn(max = 520.dp)
            .clip(RoundedCornerShape(22.dp))
            .clickable {
                hapticView.performNotrusHaptic(hapticsEnabled, NotrusHaptic.Light)
                onExpand()
            },
        shape = RoundedCornerShape(22.dp),
        color = MaterialTheme.colorScheme.surface,
        tonalElevation = 6.dp,
        shadowElevation = 6.dp,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.18f)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Icon(
                Icons.Rounded.Call,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(1.dp)) {
                Text(
                    text = call.remoteName,
                    style = MaterialTheme.typography.labelLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = durationLabel?.let { "${callPhaseLabel(call)} · $it" } ?: callPhaseLabel(call),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            IconButton(
                onClick = {
                    hapticView.performNotrusHaptic(hapticsEnabled, NotrusHaptic.Warning)
                    if (terminal) onDismiss() else onEnd()
                },
                modifier = Modifier.size(38.dp),
            ) {
                Icon(
                    if (terminal) Icons.Rounded.Close else Icons.Rounded.CallEnd,
                    contentDescription = if (terminal) "Close call status" else "End call",
                    tint = if (terminal) MaterialTheme.colorScheme.onSurfaceVariant else MaterialTheme.colorScheme.error,
                )
            }
        }
    }
}

@Composable
private fun ContactsScreen(
    state: AppUiState,
    viewModel: NotrusViewModel,
    activity: FragmentActivity,
    enhancedVisuals: Boolean,
    onOpenChat: (String) -> Unit,
) {
    val query = state.directoryQuery.trim()
    val savedMatches = remember(state.contacts, query) {
        if (query.isBlank()) {
            state.contacts
        } else {
            state.contacts.filter { user ->
                user.displayName.contains(query, ignoreCase = true) ||
                    user.username.contains(query, ignoreCase = true) ||
                    (user.directoryCode?.contains(query, ignoreCase = true) == true)
            }
        }
    }
    val relayMatches = remember(state.directoryResults, query, state.currentIdentity?.id) {
        state.directoryResults.filter { user ->
            user.id != state.currentIdentity?.id &&
                (query.isBlank() ||
                    user.displayName.contains(query, ignoreCase = true) ||
                    user.username.contains(query, ignoreCase = true) ||
                    (user.directoryCode?.contains(query, ignoreCase = true) == true))
        }
    }
    val combinedMatches = remember(savedMatches, relayMatches) {
        (savedMatches + relayMatches).distinctBy { it.id }
    }

    LaunchedEffect(query, state.currentIdentity?.id) {
        if (query.length >= MinimumDirectorySearchLength) {
            delay(280)
            if (query == state.directoryQuery.trim()) {
                viewModel.searchDirectory()
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            CurrentIdentityStrip(state = state, enhancedVisuals = enhancedVisuals)
        }

        item {
            SectionCard(
                title = "Find people",
                subtitle = "Search by username or invite code. Local saved contacts appear immediately, and relay matches are merged in after lookup.",
                enhanced = enhancedVisuals,
                accent = MaterialTheme.colorScheme.secondary,
            ) {
                OutlinedTextField(
                    value = state.directoryQuery,
                    onValueChange = viewModel::updateDirectoryQuery,
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Search username or invite code") },
                    leadingIcon = {
                        Icon(Icons.Rounded.Search, contentDescription = null)
                    },
                    shape = PillTextFieldShape,
                )
                Text(
                    text = if (query.length >= MinimumDirectorySearchLength) {
                        "Searching local contacts first, then the relay."
                    } else {
                        "Enter at least $MinimumDirectorySearchLength characters for relay search."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }

        if (query.isBlank()) {
            item {
                SectionHeader(
                    title = "Saved contacts",
                    subtitle = if (state.contacts.isEmpty()) "No local contacts saved yet." else null,
                )
            }
            if (state.contacts.isEmpty()) {
                item {
                    EmptyStateCard(
                        title = "No saved contacts",
                        body = "Search by username or invite code to save a contact into the local vault.",
                    )
                }
            } else {
                items(state.contacts, key = { it.id }) { user ->
                    ContactListRow(
                        user = user,
                        enhancedVisuals = enhancedVisuals,
                        saved = true,
                        onSave = null,
                        onDelete = { viewModel.deleteContact(user.id) },
                        onMessage = { onOpenChat(user.id) },
                    )
                }
            }
        } else {
            item {
                SectionHeader(
                    title = "Results",
                    subtitle = if (combinedMatches.isEmpty() && query.length >= MinimumDirectorySearchLength && !state.isBusy) {
                        "No local or relay matches found."
                    } else null,
                )
            }

            if (combinedMatches.isEmpty() && query.length < MinimumDirectorySearchLength) {
                item {
                    EmptyStateCard(
                        title = "Keep typing",
                        body = "Short searches show only immediate local matches. The relay search starts at three characters.",
                    )
                }
            } else if (combinedMatches.isEmpty() && !state.isBusy) {
                item {
                    EmptyStateCard(
                        title = "No matches",
                        body = "Try the exact username or the other person's invite code.",
                    )
                }
            } else {
                items(combinedMatches, key = { it.id }) { user ->
                    val saved = state.contacts.any { it.id == user.id }
                    ContactListRow(
                        user = user,
                        enhancedVisuals = enhancedVisuals,
                        saved = saved,
                        onSave = if (saved) null else { { viewModel.saveContact(user.id) } },
                        onDelete = if (saved) { { viewModel.deleteContact(user.id) } } else null,
                        onMessage = { onOpenChat(user.id) },
                    )
                }
            }
        }
    }
}

@Composable
private fun SecurityScreen(
    state: AppUiState,
    viewModel: NotrusViewModel,
    activity: FragmentActivity,
    enhancedVisuals: Boolean,
) {
    var transparencyDetailsExpanded by rememberSaveable { mutableStateOf(false) }
    var deviceDetailsExpanded by rememberSaveable { mutableStateOf(false) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            TrustOverviewCard(state = state, enhancedVisuals = enhancedVisuals)
        }

        item {
            SectionCard(
                title = "Transparency and relay trust",
                subtitle = "Security warnings stay visible here without overwhelming the normal chat flow.",
                enhanced = enhancedVisuals,
                accent = MaterialTheme.colorScheme.tertiary,
            ) {
                StatusRow(
                    title = "Transparency log",
                    value = if (state.transparency.chainValid) "Verified" else "Needs review",
                    tone = if (state.transparency.chainValid) successTone() else MaterialTheme.colorScheme.tertiary,
                )
                DetailsToggleRow(
                    title = "Relay details",
                    description = "Protocol, transport, discovery mode, and current transparency head.",
                    expanded = transparencyDetailsExpanded,
                    onToggle = { transparencyDetailsExpanded = !transparencyDetailsExpanded },
                )
                if (transparencyDetailsExpanded) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        state.transparency.head?.let { head ->
                            DetailLine(label = "Current head", value = head.take(18))
                        }
                        state.relayHealth?.let { health ->
                            DetailLine(label = "Relay protocol", value = health.protocolLabel)
                            DetailLine(label = "Transport", value = health.transportLabel.uppercase())
                            health.directoryDiscoveryMode?.let { mode ->
                                DetailLine(label = "Discovery", value = mode.replace('-', ' '))
                            }
                        }
                    }
                }
                if (state.transparency.warnings.isNotEmpty()) {
                    StatusBanner(
                        message = state.transparency.warnings.first(),
                        tone = BannerTone.Warning,
                    )
                }
                if (state.transparencyResetAvailable) {
                    FilledTonalButton(
                        onClick = viewModel::resetTransparencyTrust,
                        enabled = !state.isBusy,
                        shape = RoundedCornerShape(16.dp),
                    ) {
                        Text("Reset transparency trust")
                    }
                }
            }
        }

        item {
            SectionCard(
                title = "This device",
                subtitle = "Current device state and integrity summary.",
                enhanced = enhancedVisuals,
            ) {
                state.currentDevice?.let { device ->
                    DetailLine(label = "Device", value = device.label)
                    DetailLine(label = "Risk", value = device.riskLevel.uppercase())
                }
                DetailsToggleRow(
                    title = "Integrity details",
                    description = "Device identifier, storage mode, signature, and risk signal state.",
                    expanded = deviceDetailsExpanded,
                    onToggle = { deviceDetailsExpanded = !deviceDetailsExpanded },
                )
                if (deviceDetailsExpanded) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        state.currentDevice?.let { device ->
                            DetailLine(label = "Device ID", value = device.id)
                            DetailLine(label = "Storage", value = device.storageMode ?: "Unknown")
                        }
                        state.integrityReport?.let { report ->
                            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
                            DetailLine(label = "Code signature", value = report.codeSignatureStatus)
                            DetailLine(label = "Device check", value = report.deviceCheckStatus)
                            DetailLine(label = "Risk level", value = report.riskLevel.uppercase())
                        }
                    }
                }
            }
        }

        item {
            SectionHeader(
                title = "Linked devices",
                subtitle = if (state.linkedDevices.isEmpty()) "No linked devices registered yet." else null,
            )
        }

        if (state.linkedDevices.isEmpty()) {
            item {
                EmptyStateCard(
                    title = "No linked devices",
                    body = "When more devices are linked, you can review and revoke them here.",
                )
            }
        } else {
            items(state.linkedDevices, key = { it.id }) { device ->
                LinkedDeviceRow(
                    device = device,
                    enhancedVisuals = enhancedVisuals,
                    onRevoke = if (!device.current && device.revokedAt == null) {
                        { viewModel.revokeLinkedDevice(activity, device.id) }
                    } else {
                        null
                    },
                )
            }
        }

        item {
            SectionHeader(
                title = "Contact verification",
                subtitle = if (state.contactTrustRecords.isEmpty()) {
                    "Save or message contacts to track their Android security numbers here."
                } else {
                    "Verify changed security numbers, report abuse, or block contacts locally."
                },
            )
        }

        if (state.contactTrustRecords.isEmpty()) {
            item {
                EmptyStateCard(
                    title = "No contact trust records",
                    body = "Contacts appear here after they are saved, searched, or synced through a conversation.",
                )
            }
        } else {
            items(state.contactTrustRecords, key = { it.userId }) { record ->
                ContactTrustRow(
                    record = record,
                    enhancedVisuals = enhancedVisuals,
                    onVerify = { viewModel.verifyContact(record.userId) },
                    onReport = { viewModel.reportContact(record.userId) },
                    onBlockToggle = {
                        if (record.blockedAt == null) {
                            viewModel.blockContact(record.userId)
                        } else {
                            viewModel.unblockContact(record.userId)
                        }
                    },
                )
            }
        }

        item {
            SectionCard(
                title = "Protocol core",
                subtitle = state.protocolEngineMessage,
                enhanced = enhancedVisuals,
                accent = MaterialTheme.colorScheme.primary,
            ) {
                Text(
                    text = "Keep advanced protocol state visible here rather than mixing it into every conversation screen.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    state: AppUiState,
    viewModel: NotrusViewModel,
    activity: FragmentActivity,
    enhancedVisuals: Boolean,
    onExportArchive: () -> Unit,
    onImportArchive: () -> Unit,
    onExportChatBackup: () -> Unit,
    onImportChatBackup: () -> Unit,
    onOpenSecurity: () -> Unit,
    onOpenAppSettings: () -> Unit,
) {
    val scrollState = rememberScrollState()
    val focusManager = LocalFocusManager.current
    val clipboardManager = LocalClipboardManager.current
    val hapticView = LocalView.current
    fun haptic(type: NotrusHaptic = NotrusHaptic.Light) {
        hapticView.performNotrusHaptic(state.hapticFeedbackEnabled, type)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(scrollState)
            .padding(horizontal = 16.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        SectionCard(
            title = "General",
            subtitle = "Manage local identities and account basics stored in the encrypted Android vault.",
            enhanced = enhancedVisuals,
        ) {
            if (state.profiles.isEmpty()) {
                Text(
                    text = "No profiles stored locally.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                state.profiles.forEach { profile ->
                    ProfileRow(
                        profile = profile,
                        enhancedVisuals = enhancedVisuals,
                        current = state.currentIdentity?.id == profile.id,
                        onSwitch = if (state.currentIdentity?.id != profile.id) {
                            { viewModel.switchProfile(profile.id) }
                        } else {
                            null
                        },
                        onDelete = { viewModel.deleteProfile(activity, profile.id) },
                    )
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Text(
                text = "Create another profile",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            OutlinedTextField(
                value = state.onboardingDisplayName,
                onValueChange = viewModel::updateOnboardingDisplayName,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Display name") },
                shape = PillTextFieldShape,
            )
            OutlinedTextField(
                value = state.onboardingUsername,
                onValueChange = viewModel::updateOnboardingUsername,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Username") },
                shape = PillTextFieldShape,
            )
            Button(
                onClick = {
                    haptic(NotrusHaptic.Success)
                    focusManager.clearFocus(force = true)
                    viewModel.createProfile()
                },
                enabled = !state.isBusy,
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(Icons.Rounded.PersonAdd, contentDescription = null)
                Spacer(modifier = Modifier.width(10.dp))
                Text("Create profile")
            }
        }

        SectionCard(
            title = "Security",
            subtitle = "Fast access to trust verification, linked-device controls, and integrity state.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.tertiary,
        ) {
            Text(
                text = "Open security workspace",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = "Review transparency trust, linked devices, and device-integrity details in one place.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FilledTonalButton(
                onClick = {
                    haptic()
                    onOpenSecurity()
                },
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(Icons.Rounded.Security, contentDescription = null)
                Spacer(modifier = Modifier.width(10.dp))
                Text("Open security")
            }
        }

        SectionCard(
            title = "Devices",
            subtitle = "Current device and linked-device overview.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.secondary,
        ) {
            DetailLine(
                label = "Current device",
                value = state.currentDevice?.label ?: "Unknown",
            )
            DetailLine(
                label = "Storage mode",
                value = state.currentDevice?.storageMode ?: "Unknown",
            )
            DetailLine(
                label = "Linked devices",
                value = state.linkedDevices.size.toString(),
            )
        }

        SectionCard(
            title = "Privacy",
            subtitle = "Safe defaults stay on by default. Privacy mode adds small randomized delays to weaken simple timing correlation.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.secondary,
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Privacy mode",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (state.privacyModeEnabled) {
                            "On. Routine sync, search, and send operations use a short randomized delay."
                        } else {
                            "Off. The app uses the fastest routine relay path."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.privacyModeEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updatePrivacyMode(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Send read confirmations",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "When enabled, contacts can see when this Android device has opened their latest message.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.sendReadReceiptsToOthers,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateSendReadReceiptsToOthers(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Show read confirmations",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "When off, Notrus hides read status and exact read times that other devices send to this Android device.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.showReadReceiptsFromOthers,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateShowReadReceiptsFromOthers(enabled)
                    },
                )
            }

            Text(
                text = "Incoming calls while app is open",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = state.callForegroundPresentation == "fullscreen",
                    onClick = {
                        haptic()
                        viewModel.updateCallForegroundPresentation("fullscreen")
                    },
                    label = { Text("Full screen") },
                    shape = PillTextFieldShape,
                )
                FilterChip(
                    selected = state.callForegroundPresentation == "compact",
                    onClick = {
                        haptic()
                        viewModel.updateCallForegroundPresentation("compact")
                    },
                    label = { Text("Compact banner") },
                    shape = PillTextFieldShape,
                )
            }

            Text(
                text = "Incoming calls in background or lock screen",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilterChip(
                    selected = state.callBackgroundPresentation == "fullscreen",
                    onClick = {
                        haptic()
                        viewModel.updateCallBackgroundPresentation("fullscreen")
                    },
                    label = { Text("Full screen") },
                    shape = PillTextFieldShape,
                )
                FilterChip(
                    selected = state.callBackgroundPresentation == "notification-only",
                    onClick = {
                        haptic()
                        viewModel.updateCallBackgroundPresentation("notification-only")
                    },
                    label = { Text("Notification only") },
                    shape = PillTextFieldShape,
                )
            }
        }

        SectionCard(
            title = "Calls",
            subtitle = "Signed call signaling is available now; native voice media reports its status inside each call.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.tertiary,
        ) {
            val callsHealth = state.relayHealth?.calls
            val voiceAvailable = callsHealth?.voiceEnabled == true
            val signalingAvailable = callsHealth?.signalingEnabled == true
            val turnReady = callsHealth?.turnConfigured == true

            DetailLine(label = "Signaling", value = if (signalingAvailable) "Ready" else "Unavailable")
            DetailLine(label = "Voice media", value = if (voiceAvailable) "Ready" else "Not enabled")
            DetailLine(label = "Video media", value = if (callsHealth?.videoEnabled == true) "Ready" else "Later")
            DetailLine(label = "STUN/TURN", value = "${if (callsHealth?.stunConfigured == true) "STUN" else "No STUN"} / ${if (turnReady) "TURN" else "No TURN"}")
            DetailLine(
                label = "Microphone",
                value = when (state.microphonePermissionStatus) {
                    "granted" -> "Allowed"
                    "requesting" -> "Requesting"
                    "permanently-denied" -> "Disabled in Android settings"
                    "denied" -> "Not allowed"
                    else -> "Not checked"
                },
            )
            DetailLine(
                label = "Audio compatibility",
                value = when (state.callAudioCompatibility.status) {
                    "supported" -> "Supported"
                    "disabled-known-ringrtc-crash" -> "Disabled on this device"
                    "failed" -> "Failed diagnostics"
                    else -> "Experimental"
                },
            )
            Text(
                text = state.callAudioCompatibility.reason,
                style = MaterialTheme.typography.bodySmall,
                color = if (state.callAudioCompatibility.status == "failed" ||
                    state.callAudioCompatibility.status.startsWith("disabled")
                ) {
                    MaterialTheme.colorScheme.error
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )

            if (state.microphonePermissionStatus == "denied" || state.microphonePermissionStatus == "permanently-denied") {
                FilledTonalButton(
                    onClick = {
                        haptic()
                        onOpenAppSettings()
                    },
                    shape = RoundedCornerShape(16.dp),
                ) {
                    Icon(Icons.Rounded.Settings, contentDescription = null)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text("Open Android app settings")
                }
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Text(
                text = "Developer audio diagnostics",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = "Runs microphone, playback, and WebRTC startup probes separately so problematic devices can report the exact failing stage.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Button(
                    onClick = {
                        haptic()
                        viewModel.runAudioCallDiagnostics()
                    },
                    enabled = !state.callAudioDiagnosticsRunning,
                    shape = RoundedCornerShape(16.dp),
                ) {
                    if (state.callAudioDiagnosticsRunning) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                        )
                    } else {
                        Icon(Icons.Rounded.Mic, contentDescription = null)
                    }
                    Spacer(modifier = Modifier.width(10.dp))
                    Text(if (state.callAudioDiagnosticsRunning) "Running" else "Run diagnostics")
                }
                FilledTonalButton(
                    onClick = {
                        haptic()
                        clipboardManager.setText(AnnotatedString(state.callAudioDiagnosticsReport.toDebugText()))
                    },
                    enabled = state.callAudioDiagnosticsReport.steps.isNotEmpty(),
                    shape = RoundedCornerShape(16.dp),
                ) {
                    Icon(Icons.Rounded.Info, contentDescription = null)
                    Spacer(modifier = Modifier.width(10.dp))
                    Text("Copy report")
                }
            }
            AudioDiagnosticsReportView(state.callAudioDiagnosticsReport)

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Unsafe native diagnostics",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Keeps crash-risk diagnostics visible for testers. Normal calls stay blocked on firmware with known RingRTC native crashes.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.callsExperimentalAudioOverride,
                    onCheckedChange = { enabled ->
                        haptic(NotrusHaptic.Warning)
                        viewModel.updateCallsExperimentalAudioOverride(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Enable voice calls",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (voiceAvailable) {
                            "Allows signed encrypted call offers, answer, decline, and hang-up state on this device."
                        } else {
                            "Waiting for the selected relay to advertise voice call support."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.callsEnabled,
                    enabled = voiceAvailable,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateCallsEnabled(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Contacts only",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Reject incoming call attempts from identities outside your contact list.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.callsContactsOnly,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateCallsContactsOnly(enabled)
                    },
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Verified contacts only",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Keep calls limited to contacts whose identity safety state you have verified.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.callsVerifiedOnly,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateCallsVerifiedOnly(enabled)
                    },
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Force TURN in privacy mode",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (turnReady) {
                            "Privacy mode will prefer relay-routed encrypted media instead of direct peer candidates."
                        } else {
                            "Configure TURN on the relay before privacy-mode call routing can be enforced."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.callsForceTurnInPrivacyMode,
                    enabled = turnReady,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateCallsForceTurnInPrivacyMode(enabled)
                    },
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Call ringtone",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Incoming calls use your device ringtone. Outgoing calls use a quiet ringback beep.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.callRingtoneEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateCallRingtoneEnabled(enabled)
                    },
                )
            }
        }

        SectionCard(
            title = "Notifications",
            subtitle = "Message previews are decrypted on this device. Hiding content reduces exposure on lock screen and in notification history.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.secondary,
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Notifications",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (state.notificationsEnabled) {
                            "On. Background sync can alert you to new secure messages."
                        } else {
                            "Off. The app will not post message notifications."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.notificationsEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateNotificationsEnabled(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Reliable background delivery",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (state.notificationRealtimeEnabled) {
                            "On. Notrus keeps a lightweight background listener and Android shows a persistent service notification."
                        } else {
                            "Off. Notrus falls back to periodic Android background sync, which can be delayed."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.notificationRealtimeEnabled,
                    enabled = state.notificationsEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateNotificationRealtimeEnabled(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Text(
                text = "Notification content",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                NotificationContentVisibility.entries.forEach { option ->
                    FilterChip(
                        selected = state.notificationContentVisibility == option.key,
                        onClick = {
                            haptic()
                            viewModel.updateNotificationContentVisibility(option.key)
                        },
                        label = { Text(option.label) },
                shape = PillTextFieldShape,
                    )
                }
            }

            Text(
                text = "When privacy mode is enabled, hidden notifications stay the default unless you explicitly override it below.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Allow preview in privacy mode",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Off keeps hidden notifications while privacy mode is active.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.notificationPrivacyModeOverride,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateNotificationPrivacyModeOverride(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Text(
                text = "Lock-screen visibility",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                NotificationLockscreenVisibility.entries.forEach { option ->
                    FilterChip(
                        selected = state.notificationLockscreenVisibility == option.key,
                        onClick = {
                            haptic()
                            viewModel.updateNotificationLockscreenVisibility(option.key)
                        },
                        label = { Text(option.label) },
                shape = PillTextFieldShape,
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Group preview content",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Disable to keep group notifications generic.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.notificationGroupPreviewEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateNotificationGroupPreviewEnabled(enabled)
                    },
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Sound",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Play default alert sound for message notifications.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.notificationSoundEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateNotificationSoundEnabled(enabled)
                    },
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Vibration",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "Use vibration for message notifications.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.notificationVibrationEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateNotificationVibrationEnabled(enabled)
                    },
                )
            }
        }

        SectionCard(
            title = "Appearance",
            subtitle = "Choose light, dark, or system mode plus the global color theme and visual intensity.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.primary,
        ) {
            Text(
                text = "Mode",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                NotrusThemeMode.entries.forEach { mode ->
                    FilterChip(
                        selected = state.themeMode == mode.key,
                        onClick = {
                            haptic()
                            viewModel.updateThemeMode(mode.key)
                        },
                        label = { Text(mode.label) },
                shape = PillTextFieldShape,
                    )
                }
            }
            Text(
                text = when (NotrusThemeMode.fromKey(state.themeMode)) {
                    NotrusThemeMode.System -> "Follows Android system light or dark mode."
                    NotrusThemeMode.Light -> "Forces the light appearance until you change it."
                    NotrusThemeMode.Dark -> "Forces the dark appearance until you change it."
                },
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Text(
                text = "Color theme",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                NotrusColorTheme.entries.forEach { theme ->
                    FilterChip(
                        selected = state.colorThemePreset == theme.key,
                        onClick = {
                            haptic()
                            viewModel.updateColorTheme(theme.key)
                        },
                        label = { Text(theme.label) },
                shape = PillTextFieldShape,
                    )
                }
            }
            Text(
                text = "Theme applies across chats, contacts, account, and security screens.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Enhanced visuals",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (state.visualEffectsEnabled) {
                            "On. Animated glow layers and richer surfaces are active."
                        } else {
                            "Off. Android uses the lightest rendering path for older or weaker devices."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.visualEffectsEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateVisualEffects(enabled)
                    },
                )
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        text = "Haptic feedback",
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (state.hapticFeedbackEnabled) {
                            "On. Subtle touch feedback confirms send, archive, delete, selection, and security actions."
                        } else {
                            "Off. Notrus keeps all visual confirmations but stops in-app haptic feedback."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = state.hapticFeedbackEnabled,
                    onCheckedChange = { enabled ->
                        haptic()
                        viewModel.updateHapticFeedback(enabled)
                    },
                )
            }
        }

        SectionCard(
            title = "Relay",
            subtitle = "Use the same relay on all devices. Remote use should go through HTTPS.",
            enhanced = enhancedVisuals,
        ) {
            OutlinedTextField(
                value = state.relayOriginInput,
                onValueChange = viewModel::updateRelayOrigin,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Relay origin") },
                shape = PillTextFieldShape,
            )
            OutlinedTextField(
                value = state.witnessOriginsInput,
                onValueChange = viewModel::updateWitnessOrigins,
                modifier = Modifier.fillMaxWidth(),
                label = { Text("Witness origins") },
                shape = PillTextFieldShape,
            )
            state.relayHealth?.let { health ->
                DetailLine(label = "Users", value = health.users.toString())
                DetailLine(label = "Threads", value = health.threads.toString())
                DetailLine(label = "Transport", value = health.transportLabel.uppercase())
            }
        }

        SectionCard(
            title = "Account recovery",
            subtitle = "Recover account restores identity and future messaging continuity. It does not restore old readable chats.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.tertiary,
        ) {
            OutlinedTextField(
                value = state.exportPassphrase,
                onValueChange = viewModel::updateExportPassphrase,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Export passphrase") },
                shape = PillTextFieldShape,
            )
            FilledTonalButton(
                onClick = {
                    haptic(NotrusHaptic.Success)
                    focusManager.clearFocus(force = true)
                    onExportArchive()
                },
                enabled = !state.isBusy && state.currentIdentity != null,
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(Icons.Rounded.Download, contentDescription = null)
                Spacer(modifier = Modifier.width(10.dp))
                Text("Export account recovery")
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            OutlinedTextField(
                value = state.importPassphrase,
                onValueChange = viewModel::updateImportPassphrase,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Import passphrase") },
                shape = PillTextFieldShape,
            )
            FilledTonalButton(
                onClick = {
                    haptic(NotrusHaptic.Success)
                    focusManager.clearFocus(force = true)
                    onImportArchive()
                },
                enabled = !state.isBusy,
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(Icons.Rounded.Upload, contentDescription = null)
                Spacer(modifier = Modifier.width(10.dp))
                Text("Recover account")
            }
            StatusBanner(
                message = "Account recovery files contain account identity/recovery material only. Use Restore chat backup if you want old messages back.",
                tone = BannerTone.Info,
            )
        }

        SectionCard(
            title = "Encrypted chat backup",
            subtitle = "Export or restore local message history, group/session state, message cache, and attachment references for the active account.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.tertiary,
        ) {
            StatusBanner(
                message = "Chat backups contain message history. Use a separate strong passphrase and store them more carefully than account recovery files.",
                tone = BannerTone.Warning,
            )
            OutlinedTextField(
                value = state.chatBackupPassphrase,
                onValueChange = viewModel::updateChatBackupPassphrase,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Backup passphrase") },
                shape = PillTextFieldShape,
            )
            FilledTonalButton(
                onClick = {
                    haptic(NotrusHaptic.Success)
                    focusManager.clearFocus(force = true)
                    onExportChatBackup()
                },
                enabled = !state.isBusy && state.currentIdentity != null,
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(Icons.Rounded.Download, contentDescription = null)
                Spacer(modifier = Modifier.width(10.dp))
                Text("Export chat backup")
            }

            HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))

            OutlinedTextField(
                value = state.chatBackupImportPassphrase,
                onValueChange = viewModel::updateChatBackupImportPassphrase,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Restore passphrase") },
                shape = PillTextFieldShape,
            )
            FilledTonalButton(
                onClick = {
                    haptic(NotrusHaptic.Success)
                    focusManager.clearFocus(force = true)
                    onImportChatBackup()
                },
                enabled = !state.isBusy && state.currentIdentity != null,
                shape = RoundedCornerShape(16.dp),
            ) {
                Icon(Icons.Rounded.Upload, contentDescription = null)
                Spacer(modifier = Modifier.width(10.dp))
                Text("Restore chat backup")
            }
            StatusBanner(
                message = "Restore requires the matching account to already exist locally. It does not replace identity or device trust.",
                tone = BannerTone.Info,
            )
        }

        SectionCard(
            title = "Advanced",
            subtitle = "Local vault and Keystore inventory for device-level troubleshooting and testing.",
            enhanced = enhancedVisuals,
        ) {
            Text(
                text = "This section lists data stored on this Android device only. Relay health totals (Users/Threads) are network-wide and shown in Relay settings.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            DetailLine(
                label = "Vault catalog",
                value = if (state.deviceInventory.vaultCatalogPresent) "Present" else "Missing",
            )
            DetailLine(
                label = "Vault key",
                value = if (state.deviceInventory.vaultMasterAliasPresent) "Ready" else "Missing",
            )
            state.deviceInventory.appInstanceId?.let { DetailLine(label = "App instance", value = it) }
            state.deviceInventory.deviceKeyAlias?.let { alias ->
                DetailLine(label = "Device key alias", value = alias)
            }

            if (state.deviceInventory.profiles.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
                Text(
                    text = "Stored profiles",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                state.deviceInventory.profiles.forEach { profile ->
                    DeviceInventoryProfileRow(profile = profile)
                }
            }

            if (state.deviceInventory.hardwareAliases.isNotEmpty()) {
                HorizontalDivider(color = MaterialTheme.colorScheme.outline.copy(alpha = 0.2f))
                Text(
                    text = "Keystore aliases",
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                state.deviceInventory.hardwareAliases.forEach { alias ->
                    DeviceInventoryAliasRow(alias = alias)
                }

                val staleAliasCount = state.deviceInventory.hardwareAliases.count { it.linkedProfileId == null }
                if (staleAliasCount > 0) {
                    FilledTonalButton(
                        onClick = { viewModel.purgeStaleLocalAliases(activity) },
                        enabled = !state.isBusy,
                        shape = RoundedCornerShape(16.dp),
                    ) {
                        Text("Remove $staleAliasCount stale alias${if (staleAliasCount == 1) "" else "es"}")
                    }
                }
            }
        }

        SectionCard(
            title = "About",
            subtitle = "Project and build information for this installed Notrus client.",
            enhanced = enhancedVisuals,
            accent = MaterialTheme.colorScheme.tertiary,
        ) {
            Text(
                text = "Notrus is an independent, self-hostable encrypted messenger project. It is not affiliated with Android, Google, Signal, MLS, Cloudflare, or any third-party protocol or platform provider.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            DetailLine(label = "Version", value = BuildConfig.VERSION_NAME)
            DetailLine(label = "Build counter", value = BuildConfig.NOTRUS_BUILD_COUNTER)
            DetailLine(label = "Build ID", value = BuildConfig.NOTRUS_BUILD_ID)
            DetailLine(label = "GitHub", value = "https://github.com/Justbeginwithit/Notrus")
        }
    }
}

@Composable
private fun CurrentIdentityStrip(state: AppUiState, enhancedVisuals: Boolean) {
    val identity = state.currentIdentity
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = if (enhancedVisuals) {
            MaterialTheme.colorScheme.surface.copy(alpha = 0.78f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        tonalElevation = 0.dp,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.outline.copy(alpha = 0.12f)),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(
                Icons.Rounded.Security,
                contentDescription = null,
                modifier = Modifier.size(22.dp),
                tint = if (state.transparency.chainValid) successTone() else MaterialTheme.colorScheme.tertiary,
            )
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(
                    text = identity?.displayName ?: "Current profile",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = identity?.let { "@${it.username}" } ?: "No active profile",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            InlineStatusBadge(
                label = if (state.transparency.chainValid) "Trusted" else "Review",
                tone = if (state.transparency.chainValid) successTone() else MaterialTheme.colorScheme.tertiary,
            )
            state.relayHealth?.let { health ->
                InlineStatusBadge(
                    label = if (health.calls?.signalingEnabled == true) "Relay online" else health.protocolLabel,
                    tone = MaterialTheme.colorScheme.primary,
                )
            }
        }
    }
}

@Composable
private fun TrustOverviewCard(state: AppUiState, enhancedVisuals: Boolean) {
    SectionCard(
        title = "Security overview",
        subtitle = "Important trust signals are visible here without turning the app into a diagnostics panel.",
        enhanced = enhancedVisuals,
        accent = MaterialTheme.colorScheme.secondary,
    ) {
        StatusRow(
            title = "Transparency",
            value = if (state.transparency.chainValid) "Verified" else "Needs review",
            tone = if (state.transparency.chainValid) successTone() else MaterialTheme.colorScheme.tertiary,
        )
        StatusRow(
            title = "Current device",
            value = state.currentDevice?.storageMode ?: "Unknown",
            tone = MaterialTheme.colorScheme.primary,
        )
        StatusRow(
            title = "Privacy mode",
            value = if (state.privacyModeEnabled) "Enabled" else "Disabled",
            tone = if (state.privacyModeEnabled) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SectionCard(
    title: String,
    subtitle: String? = null,
    enhanced: Boolean = false,
    accent: Color = MaterialTheme.colorScheme.primary,
    content: @Composable ColumnScope.() -> Unit,
) {
    val containerColor by animateColorAsState(
        targetValue = if (enhanced) {
            lerp(MaterialTheme.colorScheme.surface, accent, 0.025f).copy(alpha = 0.88f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        animationSpec = tween(durationMillis = if (enhanced) 260 else 120),
        label = "section-card-container",
    )
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(PanelShape)
            .background(containerColor)
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
        content = {
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
            )
            subtitle?.let {
                Text(
                    text = it,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            content()
        },
    )
}

@Composable
private fun DetailsToggleRow(
    title: String,
    description: String,
    expanded: Boolean,
    onToggle: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onToggle)
            .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.44f))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(
            modifier = Modifier.weight(1f),
            verticalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = description,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Icon(
            imageVector = if (expanded) Icons.Rounded.KeyboardArrowUp else Icons.Rounded.KeyboardArrowDown,
            contentDescription = if (expanded) "Hide details" else "Show details",
            tint = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun SectionHeader(
    title: String,
    subtitle: String? = null,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onBackground,
        )
        subtitle?.let {
            Text(
                text = it,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun AppLoadingIndicator(
    enhanced: Boolean,
    modifier: Modifier = Modifier,
) {
    if (!enhanced) {
        LinearProgressIndicator(modifier = modifier)
        return
    }

    Column(
        modifier = modifier.padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.62f)),
        ) {
            LinearProgressIndicator(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(6.dp),
                color = MaterialTheme.colorScheme.primary.copy(alpha = 0.9f),
                trackColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.42f),
                strokeCap = StrokeCap.Round,
            )
        }
    }
}

@Composable
private fun StatusBanner(
    message: String,
    tone: BannerTone,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    val containerColor: Color
    val contentColor: Color
    val icon = when (tone) {
        BannerTone.Info -> Icons.Rounded.Info
        BannerTone.Warning -> Icons.Rounded.WarningAmber
        BannerTone.Success -> Icons.Rounded.CheckCircle
    }
    when (tone) {
        BannerTone.Info -> {
            containerColor = MaterialTheme.colorScheme.primaryContainer
            contentColor = MaterialTheme.colorScheme.onPrimaryContainer
        }

        BannerTone.Warning -> {
            containerColor = MaterialTheme.colorScheme.errorContainer
            contentColor = MaterialTheme.colorScheme.onErrorContainer
        }

        BannerTone.Success -> {
            containerColor = successTone().copy(alpha = 0.14f)
            contentColor = MaterialTheme.colorScheme.onSurface
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(containerColor.copy(alpha = 0.82f))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.Top,
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = contentColor,
            )
            Text(
                text = message,
                modifier = Modifier.weight(1f),
                style = MaterialTheme.typography.bodyMedium,
                color = contentColor,
            )
        }
        if (actionLabel != null && onAction != null) {
            TextButton(onClick = onAction) {
                Text(actionLabel)
            }
        }
    }
}

@Composable
private fun ThreadListRow(
    thread: ConversationThread,
    enhancedVisuals: Boolean,
    selected: Boolean,
    currentUserId: String?,
    onClick: () -> Unit,
) {
    val preview = thread.messages.lastOrNull()?.body?.takeIf { it.isNotBlank() }
        ?: participantsSummary(thread, currentUserId)

    val rowColor by animateColorAsState(
        targetValue = if (selected) {
            MaterialTheme.colorScheme.primaryContainer.copy(alpha = if (enhancedVisuals) 0.88f else 1f)
        } else {
            MaterialTheme.colorScheme.surface.copy(alpha = if (enhancedVisuals) 0.9f else 1f)
        },
        animationSpec = tween(durationMillis = 180),
        label = "thread-row-color",
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(rowColor)
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
            Surface(
                shape = CircleShape,
                color = if (selected) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.secondaryContainer
                },
            ) {
                Text(
                    text = (thread.title.ifBlank { participantsSummary(thread, currentUserId) }).take(1).uppercase(),
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    style = MaterialTheme.typography.titleMedium,
                    color = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSecondaryContainer,
                )
            }

            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    text = thread.title.ifBlank { participantsSummary(thread, currentUserId) },
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = preview,
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                thread.warning?.let {
                    Text(
                        text = it,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.tertiary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Column(horizontalAlignment = Alignment.End) {
                Text(
                    text = formatConversationTimestamp(thread.lastActivityAt),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = "${thread.messageCount}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
    }
}

@Composable
private fun ContactListRow(
    user: RelayUser,
    enhancedVisuals: Boolean,
    saved: Boolean,
    onSave: (() -> Unit)?,
    onDelete: (() -> Unit)?,
    onMessage: () -> Unit,
) {
    val rowColor by animateColorAsState(
        targetValue = if (enhancedVisuals) {
            lerp(MaterialTheme.colorScheme.surface, MaterialTheme.colorScheme.secondary, 0.02f).copy(alpha = 0.9f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        animationSpec = tween(durationMillis = 180),
        label = "contact-row-color",
    )
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(rowColor)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(14.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Surface(
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.secondaryContainer,
                ) {
                    Text(
                        text = user.displayName.ifBlank { user.username }.take(1).uppercase(),
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSecondaryContainer,
                    )
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = user.displayName.ifBlank { user.username },
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "@${user.username}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (saved) {
                    InlineStatusBadge(
                        label = "Saved",
                        tone = successTone(),
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                FilledTonalButton(
                    onClick = onMessage,
                    enabled = user.signalBundle != null,
                    shape = RoundedCornerShape(16.dp),
                ) {
                    Text(if (user.signalBundle != null) "Message" else "Direct unavailable")
                }
                onSave?.let {
                    TextButton(onClick = it) {
                        Text("Save")
                    }
                }
                onDelete?.let {
                    TextButton(onClick = it) {
                        Text("Delete")
                    }
                }
            }
    }
}

@Composable
private fun LinkedDeviceRow(
    device: RelayLinkedDevice,
    enhancedVisuals: Boolean,
    onRevoke: (() -> Unit)?,
) {
    val displayLabel = sanitizeDisplayValue(device.label) ?: "Unknown device"
    val displayPlatform = sanitizeDisplayValue(device.platform) ?: "unknown"
    val displayRisk = sanitizeDisplayValue(device.riskLevel)?.uppercase() ?: "UNKNOWN"
    val displayAttestationStatus = sanitizeDisplayValue(device.attestationStatus)
    val displayAttestationNote = sanitizeDisplayValue(device.attestationNote)
    val rowColor by animateColorAsState(
        targetValue = if (enhancedVisuals) {
            lerp(MaterialTheme.colorScheme.surface, MaterialTheme.colorScheme.tertiary, 0.02f).copy(alpha = 0.9f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        animationSpec = tween(durationMillis = 180),
        label = "linked-device-row-color",
    )
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(rowColor)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
            Text(
                text = displayLabel,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = "$displayPlatform · ${device.id}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (device.current) {
                    InlineStatusBadge(label = "This device", tone = MaterialTheme.colorScheme.primary)
                }
                if (device.revokedAt != null) {
                    InlineStatusBadge(label = "Revoked", tone = MaterialTheme.colorScheme.tertiary)
                } else {
                    InlineStatusBadge(label = "Risk $displayRisk", tone = successTone())
                }
                displayAttestationStatus?.let {
                    InlineStatusBadge(label = it.replace('-', ' '), tone = MaterialTheme.colorScheme.primary)
                }
            }
            displayAttestationNote?.let {
                Text(
                    text = it,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (device.current && device.revokedAt != null) {
                Text(
                    text = "This Android device is marked as revoked on the relay. Re-bootstrap this profile to restore linked-device access.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.tertiary,
                )
            }
            onRevoke?.let {
                TextButton(onClick = it) {
                    Text("Revoke linked device")
                }
            }
    }
}

@Composable
private fun ContactTrustRow(
    record: AndroidContactTrustRecord,
    enhancedVisuals: Boolean,
    onVerify: () -> Unit,
    onReport: () -> Unit,
    onBlockToggle: () -> Unit,
) {
    val rowColor by animateColorAsState(
        targetValue = when {
            record.status == "changed" -> MaterialTheme.colorScheme.errorContainer.copy(alpha = if (enhancedVisuals) 0.82f else 1f)
            enhancedVisuals -> lerp(MaterialTheme.colorScheme.surface, MaterialTheme.colorScheme.tertiary, 0.02f).copy(alpha = 0.9f)
            else -> MaterialTheme.colorScheme.surface
        },
        animationSpec = tween(durationMillis = 180),
        label = "contact-trust-row-color",
    )
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(rowColor)
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.Top,
        ) {
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Text(
                    text = record.displayName,
                    style = MaterialTheme.typography.titleMedium,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                Text(
                    text = "@${record.username}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            InlineStatusBadge(
                label = when (record.status) {
                    "changed" -> "Changed"
                    "verified" -> "Verified"
                    else -> "Unverified"
                },
                tone = when (record.status) {
                    "changed" -> MaterialTheme.colorScheme.error
                    "verified" -> successTone()
                    else -> MaterialTheme.colorScheme.tertiary
                },
            )
        }

        Text(
            text = "Security number ${record.observedFingerprint}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
        record.observedPrekeyFingerprint?.let { prekey ->
            Text(
                text = "Prekey $prekey",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (record.blockedAt != null) {
                InlineStatusBadge(label = "Blocked", tone = MaterialTheme.colorScheme.error)
            }
            record.lastReportedAt?.let {
                InlineStatusBadge(label = "Reported", tone = MaterialTheme.colorScheme.tertiary)
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FilledTonalButton(onClick = onVerify, shape = RoundedCornerShape(14.dp)) {
                Icon(Icons.Rounded.CheckCircle, contentDescription = null)
                Spacer(modifier = Modifier.width(8.dp))
                Text("Verify")
            }
            TextButton(onClick = onReport) {
                Icon(Icons.Rounded.WarningAmber, contentDescription = null)
                Spacer(modifier = Modifier.width(6.dp))
                Text("Report")
            }
            TextButton(onClick = onBlockToggle) {
                Text(if (record.blockedAt == null) "Block" else "Unblock")
            }
        }
    }
}

private fun sanitizeDisplayValue(value: String?): String? {
    val trimmed = value?.trim()?.takeIf { it.isNotEmpty() } ?: return null
    return when (trimmed.lowercase()) {
        "null", "nil", "undefined", "(null)", "<null>" -> null
        else -> trimmed
    }
}

@Composable
private fun ProfileRow(
    profile: com.notrus.android.model.LocalIdentity,
    enhancedVisuals: Boolean,
    current: Boolean,
    onSwitch: (() -> Unit)?,
    onDelete: () -> Unit,
) {
    val rowColor by animateColorAsState(
        targetValue = if (enhancedVisuals) {
            lerp(MaterialTheme.colorScheme.surface, MaterialTheme.colorScheme.primary, 0.02f).copy(alpha = 0.9f)
        } else {
            MaterialTheme.colorScheme.surface
        },
        animationSpec = tween(durationMillis = 180),
        label = "profile-row-color",
    )
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(rowColor)
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = profile.displayName,
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "@${profile.username}",
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (current) {
                    InlineStatusBadge(label = "Active", tone = successTone())
                }
            }
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                InlineStatusBadge(label = profile.storageMode, tone = MaterialTheme.colorScheme.primary)
                profile.directoryCode?.let {
                    InlineStatusBadge(label = "Invite $it", tone = successTone())
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                onSwitch?.let {
                    FilledTonalButton(onClick = it, shape = RoundedCornerShape(14.dp)) {
                        Text("Switch")
                    }
                }
                TextButton(onClick = onDelete) {
                    Text("Delete local profile")
                }
            }
    }
}

@Composable
private fun DeviceInventoryProfileRow(profile: DeviceInventoryProfile) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.82f))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
            Text(
                text = profile.displayName,
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = "@${profile.username}",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = profile.id,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                text = profile.fingerprint,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                InlineStatusBadge(label = profile.storageMode, tone = MaterialTheme.colorScheme.primary)
                if (profile.missingAliasKinds.isEmpty()) {
                    InlineStatusBadge(label = "Aliases present", tone = successTone())
                } else {
                    InlineStatusBadge(
                        label = "Missing ${profile.missingAliasKinds.joinToString("/")}",
                        tone = MaterialTheme.colorScheme.tertiary,
                    )
                }
            }
    }
}

@Composable
private fun DeviceInventoryAliasRow(alias: DeviceInventoryAlias) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RowShape)
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.82f))
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
            Text(
                text = alias.alias,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = listOfNotNull(
                    alias.kind,
                    alias.storageMode,
                    alias.ownerId?.let { "owner $it" },
                    alias.linkedProfileId?.let { "linked" } ?: "stale",
                ).joinToString(" · "),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
    }
}

private fun messageMatchesSearch(message: DecryptedMessage, query: String): Boolean {
    val normalized = query.trim()
    if (normalized.isBlank()) {
        return false
    }
    return message.body.contains(normalized, ignoreCase = true) ||
        message.senderName.contains(normalized, ignoreCase = true) ||
        message.createdAt.contains(normalized, ignoreCase = true)
}

@Composable
private fun HighlightedMessageText(
    text: String,
    query: String,
    color: Color,
) {
    val trimmedQuery = query.trim()
    if (trimmedQuery.isBlank()) {
        Text(
            text = text,
            style = MaterialTheme.typography.bodyLarge,
            color = color,
        )
        return
    }

    val highlightBackground = MaterialTheme.colorScheme.tertiaryContainer
    val highlightForeground = MaterialTheme.colorScheme.onTertiaryContainer
    val highlighted = remember(text, trimmedQuery, highlightBackground, highlightForeground) {
        buildAnnotatedString {
            val sourceLower = text.lowercase(Locale.getDefault())
            val queryLower = trimmedQuery.lowercase(Locale.getDefault())
            var cursor = 0
            while (cursor < text.length) {
                val next = sourceLower.indexOf(queryLower, startIndex = cursor)
                if (next < 0) {
                    append(text.substring(cursor))
                    break
                }
                append(text.substring(cursor, next))
                withStyle(
                    SpanStyle(
                        background = highlightBackground,
                        color = highlightForeground,
                        fontWeight = FontWeight.Bold,
                    ),
                ) {
                    append(text.substring(next, next + trimmedQuery.length))
                }
                cursor = next + trimmedQuery.length
            }
        }
    }

    Text(
        text = highlighted,
        style = MaterialTheme.typography.bodyLarge,
        color = color,
    )
}

@Composable
private fun MessageBubble(
    message: DecryptedMessage,
    enhancedVisuals: Boolean,
    isLocal: Boolean,
    searchQuery: String,
    searchMatchActive: Boolean,
    showReadReceipts: Boolean,
    hapticsEnabled: Boolean,
    onSaveAttachment: (SecureAttachmentReference) -> Unit,
    onDeleteMessage: () -> Unit,
    onDeleteForEveryone: () -> Unit,
    onEditMessage: (String) -> Unit,
) {
    val hapticView = LocalView.current
    fun haptic(type: NotrusHaptic = NotrusHaptic.Light) {
        hapticView.performNotrusHaptic(hapticsEnabled, type)
    }

    val bubbleColor by animateColorAsState(
        targetValue = when {
            message.status != "ok" -> MaterialTheme.colorScheme.errorContainer.copy(alpha = if (enhancedVisuals) 0.84f else 1f)
            isLocal -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = if (enhancedVisuals) 0.88f else 1f)
            else -> MaterialTheme.colorScheme.surface.copy(alpha = if (enhancedVisuals) 0.92f else 1f)
        },
        animationSpec = tween(durationMillis = 180),
        label = "message-bubble-color",
    )
    var infoDialogVisible by rememberSaveable(message.id) { mutableStateOf(false) }
    var editDialogVisible by rememberSaveable(message.id) { mutableStateOf(false) }
    var editText by rememberSaveable(message.id) { mutableStateOf(message.body) }
    val deletedForEveryone = message.status == "deleted-everyone"
    if (infoDialogVisible) {
        AlertDialog(
            onDismissRequest = { infoDialogVisible = false },
            confirmButton = {
                TextButton(onClick = { infoDialogVisible = false }) {
                    Text("Close")
                }
            },
            title = { Text("Message info") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    val infoLines = (message.messageInfoText ?: "Sent: ${message.createdAt}")
                        .lines()
                        .filter { it.isNotBlank() }
                        .map { line ->
                            if (!showReadReceipts && line.startsWith("Read by:")) {
                                "Read by: hidden on this device"
                            } else {
                                line
                            }
                        }
                    infoLines.forEach { line ->
                        val parts = line.split(": ", limit = 2)
                        MessageInfoRow(
                            label = parts.firstOrNull().orEmpty(),
                            value = parts.getOrNull(1) ?: line,
                        )
                    }
                }
            },
        )
    }
    if (editDialogVisible) {
        AlertDialog(
            onDismissRequest = { editDialogVisible = false },
            confirmButton = {
                TextButton(
                    enabled = editText.trim().isNotBlank(),
                    onClick = {
                        val trimmed = editText.trim()
                        editDialogVisible = false
                        haptic(NotrusHaptic.Success)
                        onEditMessage(trimmed)
                    },
                ) {
                    Text("Save")
                }
            },
            dismissButton = {
                TextButton(onClick = { editDialogVisible = false }) {
                    Text("Cancel")
                }
            },
            title = { Text("Edit message") },
            text = {
                OutlinedTextField(
                    value = editText,
                    onValueChange = { editText = it },
                    minLines = 3,
                    label = { Text("Message text") },
                    modifier = Modifier.fillMaxWidth(),
                    shape = PillTextFieldShape,
                )
            },
        )
    }
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = if (isLocal) Alignment.End else Alignment.Start,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth(0.84f)
                .widthIn(max = 520.dp)
                .clip(BubbleShape)
                .background(bubbleColor)
                .combinedClickable(
                    onClick = {},
                    onLongClick = {
                        haptic(NotrusHaptic.Medium)
                        infoDialogVisible = true
                    },
                )
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
                if (searchMatchActive) {
                    InlineStatusBadge(
                        label = "Selected search match",
                        tone = MaterialTheme.colorScheme.primary,
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (isLocal) "You" else message.senderName,
                        style = MaterialTheme.typography.labelLarge,
                        color = if (message.status != "ok") {
                            MaterialTheme.colorScheme.onErrorContainer
                        } else if (isLocal) {
                            MaterialTheme.colorScheme.onPrimaryContainer
                        } else {
                            MaterialTheme.colorScheme.onSurface
                        },
                    )
                    Text(
                        text = formatConversationTimestamp(message.createdAt),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                if (message.body.isNotBlank()) {
                    val bodyColor = if (message.status != "ok") {
                        MaterialTheme.colorScheme.onErrorContainer
                    } else if (isLocal) {
                        MaterialTheme.colorScheme.onPrimaryContainer
                    } else {
                        MaterialTheme.colorScheme.onSurface
                    }
                    HighlightedMessageText(
                        text = message.body,
                        query = searchQuery,
                        color = bodyColor,
                    )
                }
                message.editedAt?.takeIf { !deletedForEveryone }?.let {
                    Text(
                        text = "Edited ${formatConversationTimestamp(it)}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }

                if (message.attachments.isNotEmpty()) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = attachmentCountLabel(message.attachments.size),
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        message.attachments.forEach { attachment ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = attachment.fileName,
                                    modifier = Modifier.weight(1f),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                TextButton(onClick = {
                                    haptic()
                                    onSaveAttachment(attachment)
                                }) {
                                    Text("Save")
                                }
                            }
                        }
                    }
                }

                messageStatusLabel(message.status)?.let { status ->
                    InlineStatusBadge(
                        label = status,
                        tone = MaterialTheme.colorScheme.tertiary,
                    )
                }
                val visibleReadReceiptSummary = message.readReceiptSummary.takeIf { showReadReceipts }
                visibleReadReceiptSummary?.let { summary ->
                    Text(
                        text = summary,
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.align(Alignment.End),
                    )
                }
                if (visibleReadReceiptSummary == null) {
                    message.deliveryReceiptSummary?.let { summary ->
                        Text(
                            text = summary,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.align(Alignment.End),
                        )
                    }
                }
                var actionsExpanded by remember { mutableStateOf(false) }
                Box(modifier = Modifier.align(if (isLocal) Alignment.End else Alignment.Start)) {
                    IconButton(onClick = {
                        haptic(NotrusHaptic.Medium)
                        actionsExpanded = true
                    }) {
                        Icon(Icons.Rounded.MoreVert, contentDescription = "Message actions")
                    }
                    DropdownMenu(
                        expanded = actionsExpanded,
                        onDismissRequest = { actionsExpanded = false },
                    ) {
                        DropdownMenuItem(
                            text = { Text("Message info") },
                            leadingIcon = { Icon(Icons.Rounded.Info, contentDescription = null) },
                            onClick = {
                                haptic(NotrusHaptic.Medium)
                                actionsExpanded = false
                                infoDialogVisible = true
                            },
                        )
                        if (isLocal && !deletedForEveryone) {
                            DropdownMenuItem(
                                text = { Text("Edit") },
                                onClick = {
                                    haptic()
                                    actionsExpanded = false
                                    editText = message.body
                                    editDialogVisible = true
                                },
                            )
                            DropdownMenuItem(
                                text = { Text("Delete for everyone") },
                                leadingIcon = { Icon(Icons.Rounded.Delete, contentDescription = null) },
                                onClick = {
                                    haptic(NotrusHaptic.Warning)
                                    actionsExpanded = false
                                    onDeleteForEveryone()
                                },
                            )
                        }
                        DropdownMenuItem(
                            text = { Text("Delete locally") },
                            leadingIcon = { Icon(Icons.Rounded.Delete, contentDescription = null) },
                            onClick = {
                                haptic(NotrusHaptic.Warning)
                                actionsExpanded = false
                                onDeleteMessage()
                            },
                        )
                    }
                }
        }
    }
}

@Composable
private fun MessageInfoRow(
    label: String,
    value: String,
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun EmptyState(
    title: String,
    body: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        contentAlignment = Alignment.Center,
    ) {
        EmptyStateCard(
            title = title,
            body = body,
            actionLabel = actionLabel,
            onAction = onAction,
        )
    }
}

@Composable
private fun EmptyStateCard(
    title: String,
    body: String,
    actionLabel: String? = null,
    onAction: (() -> Unit)? = null,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(PanelShape)
            .background(MaterialTheme.colorScheme.surface.copy(alpha = 0.86f))
            .padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface,
                textAlign = TextAlign.Center,
            )
            Text(
                text = body,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            if (actionLabel != null && onAction != null) {
                FilledTonalButton(onClick = onAction) {
                    Text(actionLabel)
                }
            }
    }
}

@Composable
private fun DetailLine(
    label: String,
    value: String,
) {
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = value,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
    }
}

@Composable
private fun AudioDiagnosticsReportView(report: AudioDiagnosticsReport) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        DetailLine(label = "Diagnostic summary", value = report.summary)
        if (report.device.isNotBlank()) {
            DetailLine(label = "Device", value = report.device)
        }
        if (report.androidVersion.isNotBlank()) {
            DetailLine(label = "Android", value = report.androidVersion)
        }
        if (report.firmware.isNotBlank()) {
            DetailLine(label = "Firmware", value = report.firmware)
        }
        if (report.currentRoute.isNotBlank()) {
            DetailLine(label = "Audio route", value = report.currentRoute)
            DetailLine(label = "Bluetooth", value = if (report.bluetoothConnected) "Connected" else "Not connected")
            DetailLine(label = "Speaker", value = if (report.speakerphoneAvailable) "Available" else "Not reported")
        }
        report.steps.forEach { step ->
            val tone = when (step.status) {
                "passed" -> successTone()
                "blocked" -> MaterialTheme.colorScheme.tertiary
                "failed" -> MaterialTheme.colorScheme.error
                else -> MaterialTheme.colorScheme.onSurfaceVariant
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.Top,
            ) {
                Icon(
                    imageVector = when (step.status) {
                        "passed" -> Icons.Rounded.CheckCircle
                        "failed" -> Icons.Rounded.WarningAmber
                        else -> Icons.Rounded.Info
                    },
                    contentDescription = null,
                    tint = tone,
                    modifier = Modifier.size(20.dp),
                )
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(2.dp),
                ) {
                    Text(
                        text = step.name,
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "${step.status}: ${step.detail}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

private fun AudioDiagnosticsReport.toDebugText(): String =
    buildString {
        appendLine("Notrus Android audio diagnostics")
        appendLine("generatedAt=$generatedAt")
        appendLine("summary=$summary")
        appendLine("device=$device")
        appendLine("android=$androidVersion")
        appendLine("firmware=$firmware")
        appendLine("route=$currentRoute")
        appendLine("bluetoothConnected=$bluetoothConnected")
        appendLine("speakerphoneAvailable=$speakerphoneAvailable")
        appendLine("compatibility=$compatibilityStatus")
        appendLine("compatibilityReason=$compatibilityReason")
        steps.forEach { step ->
            appendLine("${step.status} | ${step.name} | ${step.detail}")
        }
    }

@Composable
private fun StatusRow(
    title: String,
    value: String,
    tone: Color,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurface,
        )
        InlineStatusBadge(label = value, tone = tone)
    }
}

@Composable
private fun InlineStatusBadge(
    label: String,
    tone: Color,
) {
    Surface(
        shape = CircleShape,
        color = tone.copy(alpha = 0.14f),
    ) {
        Text(
            text = label,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            style = MaterialTheme.typography.labelMedium,
            color = tone,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private fun participantsSummary(thread: ConversationThread, currentUserId: String?): String {
    val remoteNames = thread.participants
        .filter { participant -> currentUserId == null || participant.id != currentUserId }
        .map { participant -> participant.displayName.ifBlank { participant.username } }
    return when {
        remoteNames.isEmpty() -> "${thread.participants.size} participants"
        remoteNames.size == 1 -> remoteNames.first()
        remoteNames.size == 2 -> remoteNames.joinToString(" and ")
        else -> remoteNames.take(2).joinToString(", ") + " +${remoteNames.size - 2} more"
    }
}

private fun attachmentCountLabel(count: Int): String =
    if (count == 1) "1 attachment" else "$count attachments"

private fun messageStatusLabel(status: String): String? =
    when (status) {
        "ok" -> null
        "invalid" -> "Needs review"
        "unsupported" -> "Read only on Android"
        "missing-local-state" -> "Plaintext unavailable here"
        else -> status.replace('-', ' ').replaceFirstChar {
            if (it.isLowerCase()) {
                it.titlecase(Locale.getDefault())
            } else {
                it.toString()
            }
        }
    }

private fun formatConversationTimestamp(raw: String): String {
    val zoneId = ZoneId.systemDefault()
    return runCatching {
        val instant = Instant.parse(raw)
        val zoned = instant.atZone(zoneId)
        val now = Instant.now().atZone(zoneId)
        when {
            zoned.toLocalDate() == now.toLocalDate() ->
                DateTimeFormatter.ofLocalizedTime(FormatStyle.SHORT).format(zoned)
            zoned.year == now.year ->
                DateTimeFormatter.ofPattern("d MMM, HH:mm", Locale.getDefault()).format(zoned)
            else ->
                DateTimeFormatter.ofPattern("d MMM yyyy, HH:mm", Locale.getDefault()).format(zoned)
        }
    }.getOrElse { raw }
}

@Composable
private fun screenBackgroundBrush(): Brush {
    val background = MaterialTheme.colorScheme.background
    return Brush.verticalGradient(colors = listOf(background, background))
}

@Composable
private fun sectionCardBrush(enhanced: Boolean, accent: Color): Brush =
    if (enhanced) {
        Brush.linearGradient(
            colors = listOf(
                lerp(MaterialTheme.colorScheme.surface, accent, 0.04f).copy(alpha = 0.84f),
                lerp(MaterialTheme.colorScheme.surface, accent, 0.04f).copy(alpha = 0.84f),
            ),
        )
    } else {
        Brush.verticalGradient(
            colors = listOf(
                MaterialTheme.colorScheme.surface,
                MaterialTheme.colorScheme.surface,
            ),
        )
    }

@Composable
private fun threadRowBrush(enhanced: Boolean, selected: Boolean): Brush {
    val base = if (selected) {
        MaterialTheme.colorScheme.primaryContainer.copy(alpha = if (enhanced) 0.86f else 1f)
    } else {
        MaterialTheme.colorScheme.surface.copy(alpha = if (enhanced) 0.8f else 1f)
    }
    return Brush.verticalGradient(colors = listOf(base, base))
}

@Composable
private fun surfaceRowBrush(enhanced: Boolean, accent: Color): Brush =
    if (enhanced) {
        Brush.linearGradient(
            colors = listOf(
                lerp(MaterialTheme.colorScheme.surface, accent, 0.035f).copy(alpha = 0.82f),
                lerp(MaterialTheme.colorScheme.surface, accent, 0.035f).copy(alpha = 0.82f),
            ),
        )
    } else {
        Brush.linearGradient(
            colors = listOf(
                MaterialTheme.colorScheme.surface,
                MaterialTheme.colorScheme.surface,
            ),
        )
    }

@Composable
private fun messageBubbleBrush(enhanced: Boolean, isLocal: Boolean, hasWarning: Boolean): Brush {
    val base = when {
        hasWarning -> MaterialTheme.colorScheme.errorContainer.copy(alpha = if (enhanced) 0.88f else 1f)
        isLocal -> MaterialTheme.colorScheme.primaryContainer.copy(alpha = if (enhanced) 0.88f else 1f)
        else -> MaterialTheme.colorScheme.surface.copy(alpha = if (enhanced) 0.84f else 1f)
    }
    return Brush.verticalGradient(colors = listOf(base, base))
}

@Composable
private fun successTone(): Color = Color(0xFF2E8B57)
