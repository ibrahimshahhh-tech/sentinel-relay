package org.sentinel.app.ui

import android.content.Intent
import android.graphics.Bitmap
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.Send
import androidx.compose.material.icons.outlined.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.json.JSONObject
import org.sentinel.app.core.Engine
import org.sentinel.app.core.Msg
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

val Bg = Color(0xFF0B0D0F)
val Surface1 = Color(0xFF131619)
val Surface2 = Color(0xFF1B1F23)
val Line = Color(0xFF262C32)
val Ink = Color(0xFFE9EBED)
val Dim = Color(0xFF8B949C)
val Accent = Color(0xFF8FD3A8)
val Alert = Color(0xFFE5484D)
val Amber = Color(0xFFE0B25A)
val Mono = FontFamily.Monospace

fun fmtPid(p: String) = if (p.length == 8) p.substring(0, 4) + "-" + p.substring(4) else p
private fun clock(ts: Long): String {
    val day = 86_400_000L
    return SimpleDateFormat(if (System.currentTimeMillis() - ts < day) "HH:mm" else "d MMM", Locale.getDefault()).format(Date(ts))
}

@Composable
fun Root() {
    MaterialTheme(colorScheme = darkColorScheme(background = Bg, surface = Surface1, primary = Accent, onPrimary = Bg, onBackground = Ink, onSurface = Ink, error = Alert)) {
        Surface(Modifier.fillMaxSize(), color = Bg) {
            val enrolled by Engine.enrolled
            val locked by org.sentinel.app.core.Lock.locked
            // 0 = enrolment, 1 = locked, 2 = app. When locked, the app's screens leave
            // composition entirely, so nothing of them sits under the lock screen.
            val screen = if (!enrolled) 0 else if (locked) 1 else 2
            AnimatedContent(screen, transitionSpec = { fadeIn() togetherWith fadeOut() }, label = "root") { when (it) { 0 -> Enrol(); 1 -> LockScreen(); else -> Main() } }
        }
    }
}

@Composable
fun Label(text: String, color: Color = Dim, modifier: Modifier = Modifier) =
    Text(text.uppercase(), color = color, fontSize = 11.sp, letterSpacing = 1.4.sp, fontWeight = FontWeight.Medium, modifier = modifier)

@Composable
fun Tag(text: String, color: Color) = Text(text, color = color, fontSize = 10.sp, letterSpacing = 1.sp, fontWeight = FontWeight.SemiBold,
    modifier = Modifier.border(1.dp, color.copy(alpha = 0.45f), RoundedCornerShape(4.dp)).padding(horizontal = 5.dp, vertical = 1.dp))

@Composable
fun Card(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) =
    Column(modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(14.dp)).padding(18.dp), content = content)

@Composable
fun Avatar(text: String, color: Color = Accent, size: Int = 44) = Box(
    Modifier.size(size.dp).clip(CircleShape).background(Surface2).border(1.dp, color.copy(alpha = 0.35f), CircleShape), contentAlignment = Alignment.Center,
) { Text(text.take(2).uppercase(), color = color, fontWeight = FontWeight.SemiBold, fontSize = (size / 3).sp) }

// ---- Sign Up / Enrolment ---------------------------------------------------------------------
@Composable
fun Enrol() {
    var mode by remember { mutableIntStateOf(0) } // 0 = Create Account (public), 1 = Invite Link (team)
    var name by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var serverUrl by remember { mutableStateOf(Engine.DEFAULT_RELAY_URL) }
    var showServer by remember { mutableStateOf(false) }
    var link by remember { mutableStateOf("") }
    val busy by Engine.busy
    val status by Engine.status
    Column(
        Modifier.fillMaxSize().systemBarsPadding().imePadding().verticalScroll(rememberScrollState()).padding(28.dp),
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(Icons.Outlined.Shield, null, tint = Accent, modifier = Modifier.size(40.dp))
        Spacer(Modifier.height(16.dp))
        Text("Sentinel", color = Ink, fontSize = 34.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp)
        Spacer(Modifier.height(6.dp))
        Text("End-to-end encrypted messaging with hardware-backed keys.", color = Dim, fontSize = 15.sp)
        Spacer(Modifier.height(24.dp))
        Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(10.dp)).padding(4.dp)) {
            listOf("Create Account", "Invite Link").forEachIndexed { i, title ->
                Box(
                    Modifier.weight(1f).clip(RoundedCornerShape(8.dp))
                        .background(if (mode == i) Accent else Color.Transparent)
                        .clickable { mode = i }.padding(vertical = 10.dp),
                    contentAlignment = Alignment.Center,
                ) { Text(title, color = if (mode == i) Bg else Dim, fontSize = 13.sp, fontWeight = FontWeight.SemiBold) }
            }
        }
        Spacer(Modifier.height(22.dp))
        if (mode == 0) {
            Label("Display name")
            Spacer(Modifier.height(6.dp))
            BasicTextField(name, { name = it }, singleLine = true, textStyle = TextStyle(color = Ink, fontSize = 15.sp), cursorBrush = SolidColor(Accent),
                keyboardOptions = KeyboardCapitalization.Words.let { KeyboardOptions(capitalization = it) },
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(12.dp)).padding(14.dp),
                decorationBox = { inner -> if (name.isEmpty()) Text("Your name", color = Dim, fontSize = 15.sp); inner() })
            Spacer(Modifier.height(14.dp))
            Label("Username")
            Spacer(Modifier.height(6.dp))
            Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(12.dp)).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("@", color = Accent, fontSize = 15.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.width(4.dp))
                Box(Modifier.weight(1f)) {
                    BasicTextField(username, { username = it.lowercase().filter { c -> c.isLetterOrDigit() || c == '_' }.take(24) }, singleLine = true,
                        textStyle = TextStyle(color = Ink, fontSize = 15.sp, fontFamily = Mono), cursorBrush = SolidColor(Accent), modifier = Modifier.fillMaxWidth())
                    if (username.isEmpty()) Text("username", color = Dim, fontSize = 15.sp, fontFamily = Mono)
                }
            }
            Spacer(Modifier.height(10.dp))
            Text(
                if (showServer) "Hide server settings" else "Custom relay server",
                color = Dim, fontSize = 12.sp,
                modifier = Modifier.clickable { showServer = !showServer }.padding(vertical = 4.dp),
            )
            if (showServer) {
                Spacer(Modifier.height(6.dp))
                Label("Relay server URL")
                Spacer(Modifier.height(6.dp))
                BasicTextField(serverUrl, { serverUrl = it }, singleLine = true, textStyle = TextStyle(color = Ink, fontSize = 14.sp, fontFamily = Mono), cursorBrush = SolidColor(Accent),
                    modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(12.dp)).padding(14.dp))
            }
            Spacer(Modifier.height(8.dp))
            Text("Your encryption keys are generated on this phone and never leave it. Friends find you by @username, Sentinel ID, or QR code.", color = Dim, fontSize = 12.sp, lineHeight = 18.sp)
            Spacer(Modifier.height(20.dp))
            Button({ Engine.signup(serverUrl, name, username) },
                enabled = !busy && name.isNotBlank() && username.length >= 3 && serverUrl.startsWith("https://") && serverUrl.length > 10,
                shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth().height(52.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg, disabledContainerColor = Surface2, disabledContentColor = Dim)) {
                if (busy) CircularProgressIndicator(Modifier.size(18.dp), color = Dim, strokeWidth = 2.dp) else Text("Create account", fontWeight = FontWeight.SemiBold)
            }
        } else {
            Label("Enrolment code")
            Spacer(Modifier.height(8.dp))
            BasicTextField(link, { link = it }, textStyle = TextStyle(color = Ink, fontSize = 14.sp, fontFamily = Mono), cursorBrush = SolidColor(Accent), maxLines = 4,
                modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(12.dp)).padding(16.dp).heightIn(min = 64.dp))
            Spacer(Modifier.height(10.dp))
            Text("For private team relays: paste the single-use sentinel://enrol link issued by your admin.", color = Dim, fontSize = 13.sp, lineHeight = 19.sp)
            Spacer(Modifier.height(20.dp))
            Button({ Engine.enrol(link) }, enabled = !busy && link.startsWith("sentinel://"), shape = RoundedCornerShape(12.dp), modifier = Modifier.fillMaxWidth().height(52.dp),
                colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg, disabledContainerColor = Surface2, disabledContentColor = Dim)) {
                if (busy) CircularProgressIndicator(Modifier.size(18.dp), color = Dim, strokeWidth = 2.dp) else Text("Enrol this device", fontWeight = FontWeight.SemiBold)
            }
        }
        if (status.isNotEmpty()) { Spacer(Modifier.height(16.dp)); Text(status, color = if (status.contains("failed", ignoreCase = true)) Alert else Dim, fontSize = 13.sp) }
    }
}

// ---- Main shell -------------------------------------------------------------------------------
private data class TabDef(val title: String, val icon: ImageVector)
private val tabs = listOf(TabDef("Chats", Icons.Outlined.Forum), TabDef("Contacts", Icons.Outlined.Groups), TabDef("Map", Icons.Outlined.Map), TabDef("Safety", Icons.Outlined.HealthAndSafety), TabDef("Device", Icons.Outlined.Security))

@Composable
fun Main() {
    var tab by remember { mutableIntStateOf(0) }
    var conv by remember { mutableStateOf<String?>(null) }
    val pendingAdd by Engine.pendingAddQuery
    LaunchedEffect(pendingAdd) { if (!pendingAdd.isNullOrBlank()) tab = 1 }
    if (conv != null) { ChatScreen(conv!!) { conv = null }; return }
    val connected by Engine.connected
    val status by Engine.status
    val activeSos by Engine.sos
    Column(Modifier.fillMaxSize().statusBarsPadding()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
            Text(tabs[tab].title, color = Ink, fontSize = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp, modifier = Modifier.weight(1f))
            Box(Modifier.size(7.dp).clip(CircleShape).background(if (connected) Accent else Amber))
            Spacer(Modifier.width(7.dp))
            Label(if (connected) "Secure link" else "Offline", if (connected) Accent else Amber)
        }
        if (activeSos != null) Row(Modifier.fillMaxWidth().background(Alert).clickable { tab = 3 }.padding(horizontal = 22.dp, vertical = 10.dp)) {
            Text("SOS ACTIVE  ·  ${activeSos!!.optString("status").uppercase()}", color = Color.White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, letterSpacing = 1.sp)
        }
        if (status.isNotEmpty()) Text(status, color = Amber, fontSize = 13.sp, modifier = Modifier.fillMaxWidth().background(Surface1).padding(horizontal = 22.dp, vertical = 9.dp))
        Box(Modifier.weight(1f)) {
            when (tab) { 0 -> Conversations({ conv = it }, { tab = 1 }); 1 -> Team { conv = it }; 2 -> TeamMap(); 3 -> Safety(); else -> Device() }
        }
        HorizontalDivider(color = Line)
        Row(Modifier.fillMaxWidth().background(Bg).navigationBarsPadding().padding(vertical = 8.dp)) {
            tabs.forEachIndexed { i, t ->
                Column(Modifier.weight(1f).clickable { tab = i }.padding(vertical = 6.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                    Icon(t.icon, t.title, tint = if (i == tab) Accent else Dim, modifier = Modifier.size(23.dp))
                    Spacer(Modifier.height(4.dp))
                    Text(t.title, color = if (i == tab) Ink else Dim, fontSize = 11.sp)
                }
            }
        }
    }
}

private data class ConvRow(val id: String, val title: String, val sub: String, val tag: String?, val sim: Boolean, val last: Msg?, val unread: Int)

private fun nameOf(pid: String): String = Engine.directory.value.firstOrNull { it.optString("pid") == pid }?.optString("callsign") ?: fmtPid(pid)

@Composable
fun Conversations(open: (String) -> Unit, openContacts: () -> Unit = {}) {
    val t = Engine.tick.intValue
    val dir by Engine.directory
    val groups by Engine.groups
    val incomingCount = remember(dir) { dir.count { it.optString("relation") == "pending" && it.optString("direction") == "incoming" } }
    val rows = remember(t, dir, groups) {
        val d = Engine.db
        val out = mutableListOf<ConvRow>()
        for (g in groups) { val id = "g:" + g.optString("id"); out += ConvRow(id, g.optString("name"), "${g.optJSONArray("members")?.length() ?: 0} members", g.optString("kind").uppercase(), false, d?.last(id), d?.unread(id) ?: 0) }
        for (p in dir) if (p.optString("relation") == "contact") { val id = p.optString("pid"); out += ConvRow(id, p.optString("callsign"), p.optString("name"), null, p.optInt("simulated") == 1, d?.last(id), d?.unread(id) ?: 0) }
        for ((id, title) in listOf("sys:command" to "Command announcements", "sys:security" to "Security notices")) d?.last(id)?.let { out += ConvRow(id, title, "", "SYSTEM", false, it, d.unread(id)) }
        out.sortedByDescending { it.last?.ts ?: 0 }
    }
    Column(Modifier.fillMaxSize()) {
        if (incomingCount > 0) {
            Row(Modifier.fillMaxWidth().background(Surface1).clickable(onClick = openContacts).padding(horizontal = 22.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Outlined.PersonAdd, null, tint = Accent, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(10.dp))
                Text("$incomingCount incoming contact request${if (incomingCount > 1) "s" else ""}", color = Accent, fontSize = 14.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f))
                Text("Review", color = Ink, fontSize = 13.sp)
            }
            HorizontalDivider(color = Line)
        }
        if (rows.isEmpty()) {
            Column(Modifier.fillMaxSize().padding(32.dp), verticalArrangement = Arrangement.Center, horizontalAlignment = Alignment.CenterHorizontally) {
                Icon(Icons.Outlined.Forum, null, tint = Dim, modifier = Modifier.size(36.dp))
                Spacer(Modifier.height(12.dp))
                Text("No chats yet", color = Ink, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                Spacer(Modifier.height(6.dp))
                Text("Add friends by @username, Sentinel ID, or QR code in Contacts.", color = Dim, fontSize = 13.sp)
                Spacer(Modifier.height(16.dp))
                Button(openContacts, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) {
                    Text("Add Contact", fontWeight = FontWeight.SemiBold)
                }
            }
            return
        }
        LazyColumn(Modifier.fillMaxSize()) {
            items(rows, key = { it.id }) { r ->
                Row(Modifier.fillMaxWidth().clickable { open(r.id) }.padding(horizontal = 22.dp, vertical = 13.dp), verticalAlignment = Alignment.CenterVertically) {
                    Avatar(r.title, if (r.tag == "SYSTEM") Amber else Accent)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(r.title, color = Ink, fontSize = 16.sp, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, false))
                            if (r.tag != null) { Spacer(Modifier.width(8.dp)); Tag(r.tag, Dim) }
                            if (r.sim) { Spacer(Modifier.width(8.dp)); Tag("SIM", Amber) }
                        }
                        Spacer(Modifier.height(3.dp))
                        Text(r.last?.let { (if (it.mine) "You: " else "") + it.body.replace("\n", " ") } ?: r.sub, color = Dim, fontSize = 14.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    Column(horizontalAlignment = Alignment.End) {
                        if (r.last != null) Text(clock(r.last.ts), color = Dim, fontSize = 12.sp)
                        if (r.unread > 0) { Spacer(Modifier.height(5.dp)); Box(Modifier.clip(CircleShape).background(Accent).padding(horizontal = 7.dp, vertical = 2.dp)) { Text("${r.unread}", color = Bg, fontSize = 11.sp, fontWeight = FontWeight.Bold) } }
                    }
                }
            }
        }
    }
}

// ---- Chat --------------------------------------------------------------------------------------
private val priorities = listOf("routine", "priority", "immediate", "flash")
private fun priColor(p: String) = when (p) { "flash" -> Alert; "immediate" -> Amber; "priority" -> Accent; else -> Dim }

@Composable
fun ChatScreen(conv: String, back: () -> Unit) {
    BackHandler(onBack = back)
    val t = Engine.tick.intValue
    val msgs = remember(t, conv) { Engine.db?.messages(conv) ?: emptyList() }
    val isGroup = conv.startsWith("g:")
    val isSys = conv.startsWith("sys:")
    val title = when {
        isGroup -> Engine.groups.value.firstOrNull { it.optString("id") == conv.substring(2) }?.optString("name") ?: "Group"
        conv == "sys:command" -> "Command announcements"
        conv == "sys:security" -> "Security notices"
        else -> nameOf(conv)
    }
    var text by remember { mutableStateOf("") }
    var pri by remember { mutableStateOf("routine") }
    var showSafety by remember { mutableStateOf(false) }
    val list = rememberLazyListState()
    DisposableEffect(conv) { onDispose { Engine.opened(null) } }
    LaunchedEffect(msgs.size) { Engine.opened(conv); if (msgs.isNotEmpty()) list.animateScrollToItem(msgs.size - 1) }
    Column(Modifier.fillMaxSize().systemBarsPadding().imePadding()) {
        Row(Modifier.fillMaxWidth().padding(horizontal = 8.dp, vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(back) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, "Back", tint = Ink) }
            Column(Modifier.weight(1f)) {
                Text(title, color = Ink, fontSize = 18.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(if (isSys) Icons.Outlined.Campaign else Icons.Outlined.Lock, null, tint = if (isSys) Amber else Accent, modifier = Modifier.size(12.dp))
                    Spacer(Modifier.width(5.dp))
                    Text(if (isSys) "From the relay over TLS. Not end-to-end encrypted." else if (isGroup) "End-to-end encrypted group" else "End-to-end encrypted  ·  ${fmtPid(conv)}", color = Dim, fontSize = 12.sp)
                }
            }
            if (!isGroup && !isSys) IconButton({ showSafety = true }) { Icon(Icons.Outlined.VerifiedUser, "Verify", tint = Dim) }
        }
        HorizontalDivider(color = Line)
        LazyColumn(Modifier.weight(1f).fillMaxWidth(), state = list, contentPadding = PaddingValues(horizontal = 14.dp, vertical = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(msgs, key = { it.id }) { m -> Bubble(m, isGroup) }
        }
        if (!isSys) {
            HorizontalDivider(color = Line)
            Row(Modifier.fillMaxWidth().padding(start = 14.dp, end = 14.dp, top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                priorities.forEach { p ->
                    val on = p == pri
                    Text(p.uppercase(), color = if (on) priColor(p) else Dim, fontSize = 10.sp, letterSpacing = 1.sp, fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.clip(RoundedCornerShape(6.dp)).border(1.dp, if (on) priColor(p).copy(alpha = 0.6f) else Line, RoundedCornerShape(6.dp)).clickable { pri = p }.padding(horizontal = 9.dp, vertical = 5.dp))
                }
            }
            Row(Modifier.fillMaxWidth().padding(12.dp), verticalAlignment = Alignment.Bottom) {
                BasicTextField(text, { text = it }, textStyle = TextStyle(color = Ink, fontSize = 16.sp), cursorBrush = SolidColor(Accent), maxLines = 5,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.Sentences),
                    decorationBox = { inner -> Box { if (text.isEmpty()) Text("Message", color = Dim, fontSize = 16.sp); inner() } },
                    modifier = Modifier.weight(1f).clip(RoundedCornerShape(22.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(22.dp)).padding(horizontal = 18.dp, vertical = 13.dp))
                Spacer(Modifier.width(10.dp))
                val can = text.isNotBlank()
                Box(Modifier.size(48.dp).clip(CircleShape).background(if (can) Accent else Surface2).clickable(enabled = can) { Engine.sendText(conv, text.trim(), pri); text = ""; pri = "routine" }, contentAlignment = Alignment.Center) {
                    Icon(Icons.AutoMirrored.Outlined.Send, "Send", tint = if (can) Bg else Dim, modifier = Modifier.size(20.dp))
                }
            }
        }
    }
    if (showSafety) {
        val num = remember(conv) { Engine.safetyNumber(conv) }
        AlertDialog(onDismissRequest = { showSafety = false }, containerColor = Surface1, confirmButton = { TextButton({ showSafety = false }) { Text("Close", color = Accent) } },
            title = { Text("Security code with $title", color = Ink, fontSize = 18.sp) },
            text = { Column {
                Text(num?.chunked(5)?.chunked(4)?.joinToString("\n") { it.joinToString("  ") } ?: "Exchange a message first to establish a session.", color = Ink, fontFamily = Mono, fontSize = 15.sp, lineHeight = 24.sp)
                Spacer(Modifier.height(12.dp))
                Text("Compare these digits with the same screen on their device, in person or over a trusted channel. If they match, nobody is intercepting this conversation.", color = Dim, fontSize = 13.sp, lineHeight = 19.sp)
            } })
    }
}

@Composable
private fun Bubble(m: Msg, group: Boolean) {
    if (m.pri == "system") { Text(m.body, color = Amber, fontSize = 12.sp, modifier = Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 6.dp)); return }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = if (m.mine) Arrangement.End else Arrangement.Start) {
        Column(Modifier.widthIn(max = 300.dp).clip(RoundedCornerShape(16.dp)).background(if (m.mine) Color(0xFF1D2B24) else Surface1)
            .border(1.dp, if (m.pri == "flash") Alert.copy(alpha = 0.7f) else if (m.mine) Color(0xFF2B4034) else Line, RoundedCornerShape(16.dp)).padding(horizontal = 14.dp, vertical = 9.dp)) {
            if (group && !m.mine) { Text(nameOf(m.sender), color = Accent, fontSize = 12.sp, fontWeight = FontWeight.SemiBold); Spacer(Modifier.height(2.dp)) }
            if (m.pri != "routine") { Label(m.pri, priColor(m.pri)); Spacer(Modifier.height(3.dp)) }
            Text(m.body, color = Ink, fontSize = 15.sp, lineHeight = 21.sp)
            Spacer(Modifier.height(3.dp))
            Text(clock(m.ts) + if (m.mine) "  ·  " + when (m.status) { -1 -> "Not sent"; 0 -> "Queued"; 1 -> "Sent"; 2 -> "Delivered"; else -> "Read" } else "",
                color = if (m.status == -1) Alert else if (m.status == 3) Accent else Dim, fontSize = 11.sp, modifier = Modifier.align(Alignment.End))
        }
    }
}

// ---- Contacts / Team ---------------------------------------------------------------------------
private fun makeQrBitmap(content: String, size: Int = 512): Bitmap {
    val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, size, size)
    val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888)
    for (x in 0 until size) {
        for (y in 0 until size) {
            bmp.setPixel(x, y, if (matrix.get(x, y)) android.graphics.Color.BLACK else android.graphics.Color.WHITE)
        }
    }
    return bmp
}

@Composable
fun Team(open: (String) -> Unit) {
    val dir by Engine.directory
    val me by Engine.me
    val ctx = LocalContext.current
    val clipboard = LocalClipboardManager.current
    var query by remember { mutableStateOf("") }
    var searching by remember { mutableStateOf(false) }
    var found by remember { mutableStateOf<JSONObject?>(null) }
    var searchErr by remember { mutableStateOf<String?>(null) }
    var showQr by remember { mutableStateOf(false) }
    var showNewGroup by remember { mutableStateOf(false) }
    val pendingAdd by Engine.pendingAddQuery

    LaunchedEffect(pendingAdd) {
        val q = pendingAdd
        if (!q.isNullOrBlank()) {
            query = q
            Engine.pendingAddQuery.value = null
            searching = true; searchErr = null; found = null
            Engine.lookupUser(q) { res, err -> found = res; searchErr = err; searching = false }
        }
    }

    val incoming = remember(dir) { dir.filter { it.optString("relation") == "pending" && it.optString("direction") == "incoming" } }
    val outgoing = remember(dir) { dir.filter { it.optString("relation") == "pending" && it.optString("direction") == "outgoing" } }
    val contacts = remember(dir) { dir.filter { it.optString("relation") == "contact" } }
    val others = remember(dir) { dir.filter { it.optString("relation") == "none" } }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(bottom = 24.dp)) {
        item {
            Column(Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton({ showQr = true }, Modifier.weight(1f), shape = RoundedCornerShape(10.dp)) {
                        Icon(Icons.Outlined.QrCode2, null, tint = Accent, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("My QR", color = Ink, fontSize = 13.sp)
                    }
                    OutlinedButton({ showNewGroup = true }, Modifier.weight(1f), shape = RoundedCornerShape(10.dp), enabled = contacts.isNotEmpty()) {
                        Icon(Icons.Outlined.GroupAdd, null, tint = Accent, modifier = Modifier.size(18.dp))
                        Spacer(Modifier.width(6.dp))
                        Text("New Group", color = if (contacts.isNotEmpty()) Ink else Dim, fontSize = 13.sp)
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Box(Modifier.weight(1f).clip(RoundedCornerShape(10.dp)).background(Surface1).border(1.dp, Line, RoundedCornerShape(10.dp)).padding(horizontal = 14.dp, vertical = 12.dp)) {
                        BasicTextField(query, { query = it }, singleLine = true, textStyle = TextStyle(color = Ink, fontSize = 14.sp, fontFamily = Mono), cursorBrush = SolidColor(Accent), modifier = Modifier.fillMaxWidth())
                        if (query.isEmpty()) Text("Add by @username or XXXX-XXXX", color = Dim, fontSize = 13.sp)
                    }
                    Button({
                        searching = true; searchErr = null; found = null
                        Engine.lookupUser(query) { res, err -> found = res; searchErr = err; searching = false }
                    }, enabled = !searching && query.trim().length >= 2, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) {
                        Text(if (searching) "…" else "Find", fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    }
                }
                if (searchErr != null) Text(searchErr!!, color = Amber, fontSize = 12.sp)
                found?.let { u ->
                    val uPid = u.optString("pid")
                    val uRel = u.optString("relation")
                    Row(Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(Surface1).border(1.dp, Accent.copy(alpha = 0.4f), RoundedCornerShape(12.dp)).padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                        Avatar(u.optString("callsign"), Accent, 40)
                        Spacer(Modifier.width(12.dp))
                        Column(Modifier.weight(1f)) {
                            Text(u.optString("callsign"), color = Ink, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                            Text("${u.optString("name")}  ·  ${fmtPid(uPid)}", color = Dim, fontSize = 12.sp, fontFamily = Mono)
                        }
                        when (uRel) {
                            "self" -> Tag("YOU", Accent)
                            "contact" -> TextButton({ open(uPid) }) { Text("Chat", color = Accent, fontWeight = FontWeight.SemiBold) }
                            "pending_out" -> Tag("SENT", Amber)
                            "pending_in" -> Button({ Engine.respondContact(uPid, "accept"); found = null; query = "" }, shape = RoundedCornerShape(8.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) { Text("Accept", fontSize = 12.sp) }
                            else -> Button({ Engine.action("/v1/contacts/request", JSONObject().put("pid", uPid)); found = null; query = "" }, shape = RoundedCornerShape(8.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) { Text("Add", fontSize = 12.sp) }
                        }
                    }
                }
            }
            HorizontalDivider(color = Line)
        }

        if (incoming.isNotEmpty()) {
            item { Label("Incoming requests", Accent, Modifier.padding(start = 22.dp, top = 14.dp, bottom = 4.dp)) }
            items(incoming, key = { "in:" + it.optString("pid") }) { p ->
                val pid = p.optString("pid")
                Row(Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Avatar(p.optString("callsign"), Amber)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(p.optString("callsign"), color = Ink, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                        Text("${p.optString("name")}  ·  ${fmtPid(pid)}", color = Dim, fontSize = 12.sp, fontFamily = Mono)
                    }
                    TextButton({ Engine.respondContact(pid, "decline") }) { Text("Decline", color = Dim, fontSize = 13.sp) }
                    Button({ Engine.respondContact(pid, "accept") }, shape = RoundedCornerShape(8.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg), contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)) {
                        Text("Accept", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        if (outgoing.isNotEmpty()) {
            item { Label("Sent requests", Dim, Modifier.padding(start = 22.dp, top = 14.dp, bottom = 4.dp)) }
            items(outgoing, key = { "out:" + it.optString("pid") }) { p ->
                val pid = p.optString("pid")
                Row(Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Avatar(p.optString("callsign"), Dim)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(p.optString("callsign"), color = Ink, fontSize = 15.sp, fontWeight = FontWeight.Medium)
                        Text("${p.optString("name")}  ·  ${fmtPid(pid)}", color = Dim, fontSize = 12.sp, fontFamily = Mono)
                    }
                    Tag("PENDING", Amber)
                }
            }
        }

        if (contacts.isNotEmpty()) {
            item { Label("Contacts", Dim, Modifier.padding(start = 22.dp, top = 14.dp, bottom = 4.dp)) }
            items(contacts, key = { "c:" + it.optString("pid") }) { p ->
                val pid = p.optString("pid")
                Row(Modifier.fillMaxWidth().clickable { open(pid) }.padding(horizontal = 22.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Avatar(p.optString("callsign"), if (p.optInt("checked_in") == 1) Accent else Dim)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(p.optString("callsign"), color = Ink, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                            if (p.optInt("simulated") == 1) { Spacer(Modifier.width(8.dp)); Tag("SIM", Amber) }
                        }
                        Text(listOf(p.optString("name"), p.optString("title")).filter { it.isNotEmpty() }.joinToString("  ·  "), color = Dim, fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                        Text(fmtPid(pid), color = Dim, fontSize = 12.sp, fontFamily = Mono)
                    }
                    Icon(Icons.Outlined.Forum, null, tint = Accent, modifier = Modifier.size(20.dp))
                }
            }
        }

        if (others.isNotEmpty()) {
            item { Label("Directory", Dim, Modifier.padding(start = 22.dp, top = 14.dp, bottom = 4.dp)) }
            items(others, key = { "o:" + it.optString("pid") }) { p ->
                val pid = p.optString("pid")
                Row(Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Avatar(p.optString("callsign"), Dim)
                    Spacer(Modifier.width(14.dp))
                    Column(Modifier.weight(1f)) {
                        Text(p.optString("callsign"), color = Ink, fontSize = 16.sp, fontWeight = FontWeight.Medium)
                        Text("${p.optString("name")}  ·  ${fmtPid(pid)}", color = Dim, fontSize = 12.sp, fontFamily = Mono)
                    }
                    TextButton({ Engine.action("/v1/contacts/request", JSONObject().put("pid", pid)) }) { Text("Request", color = Accent, fontSize = 13.sp) }
                }
            }
        }
    }

    if (showQr) {
        val myHandle = me?.optString("callsign")?.takeIf { it.isNotBlank() } ?: fmtPid(Engine.pid)
        val qrLink = "sentinel://add?q=${if (myHandle.startsWith("@")) myHandle else Engine.pid}"
        val bmp = remember(qrLink) { makeQrBitmap(qrLink) }
        AlertDialog(
            onDismissRequest = { showQr = false },
            containerColor = Surface1,
            title = { Text("My Sentinel QR", color = Ink) },
            text = {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
                    Box(Modifier.clip(RoundedCornerShape(14.dp)).background(Color.White).padding(12.dp)) {
                        Image(bmp.asImageBitmap(), "QR Code", Modifier.size(200.dp))
                    }
                    Spacer(Modifier.height(14.dp))
                    Text(myHandle, color = Ink, fontSize = 18.sp, fontWeight = FontWeight.SemiBold, fontFamily = Mono)
                    Text("ID: ${fmtPid(Engine.pid)}", color = Dim, fontSize = 13.sp, fontFamily = Mono)
                    Spacer(Modifier.height(10.dp))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton({ clipboard.setText(AnnotatedString(myHandle)) }) { Text("Copy", color = Ink) }
                        Button({
                            val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, "Add me on Sentinel: $myHandle (ID: ${fmtPid(Engine.pid)}) — $qrLink")
                            ctx.startActivity(Intent.createChooser(send, "Share Sentinel contact"))
                        }, colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) { Text("Share") }
                    }
                }
            },
            confirmButton = { TextButton({ showQr = false }) { Text("Done", color = Accent) } },
        )
    }

    if (showNewGroup) {
        var gName by remember { mutableStateOf("") }
        val picked = remember { mutableStateListOf<String>() }
        var gErr by remember { mutableStateOf<String?>(null) }
        var creating by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { if (!creating) showNewGroup = false },
            containerColor = Surface1,
            title = { Text("New encrypted group", color = Ink) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Box(Modifier.fillMaxWidth().clip(RoundedCornerShape(10.dp)).background(Bg).border(1.dp, Line, RoundedCornerShape(10.dp)).padding(12.dp)) {
                        BasicTextField(gName, { gName = it }, singleLine = true, textStyle = TextStyle(color = Ink, fontSize = 15.sp), cursorBrush = SolidColor(Accent), modifier = Modifier.fillMaxWidth())
                        if (gName.isEmpty()) Text("Group name", color = Dim, fontSize = 15.sp)
                    }
                    Label("Select members")
                    Column(Modifier.heightIn(max = 220.dp).verticalScroll(rememberScrollState())) {
                        contacts.forEach { p ->
                            val pid = p.optString("pid")
                            val sel = pid in picked
                            Row(Modifier.fillMaxWidth().clickable { if (sel) picked.remove(pid) else picked.add(pid) }.padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(sel, { if (it) picked.add(pid) else picked.remove(pid) }, colors = CheckboxDefaults.colors(checkedColor = Accent, checkmarkColor = Bg))
                                Column {
                                    Text(p.optString("callsign"), color = Ink, fontSize = 14.sp)
                                    Text(p.optString("name"), color = Dim, fontSize = 12.sp)
                                }
                            }
                        }
                    }
                    if (gErr != null) Text(gErr!!, color = Alert, fontSize = 12.sp)
                }
            },
            confirmButton = {
                Button({
                    creating = true; gErr = null
                    Engine.createGroup(gName, picked.toList()) { convId, err ->
                        creating = false
                        if (convId != null) { showNewGroup = false; open(convId) } else gErr = err
                    }
                }, enabled = !creating && gName.isNotBlank() && picked.isNotEmpty(), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) {
                    Text(if (creating) "Creating…" else "Create", fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = { TextButton({ showNewGroup = false }, enabled = !creating) { Text("Cancel", color = Dim) } },
        )
    }
}

// ---- Safety -------------------------------------------------------------------------------------
@Composable
fun Safety() {
    val me by Engine.me
    val active by Engine.sos
    Column(Modifier.fillMaxSize().padding(horizontal = 18.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Card {
            Label(if (active != null) "Emergency alert is active" else "Emergency", if (active != null) Alert else Dim)
            Spacer(Modifier.height(16.dp))
            Box(Modifier.fillMaxWidth().height(132.dp).clip(RoundedCornerShape(16.dp)).background(if (active != null) Alert.copy(alpha = 0.16f) else Alert)
                .border(1.dp, Alert, RoundedCornerShape(16.dp)).pointerInput(active) { detectTapGestures(onLongPress = { if (active == null) Engine.raiseSos("sos") }) }, contentAlignment = Alignment.Center) {
                Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(if (active != null) "SOS SENT" else "SOS", color = Color.White, fontSize = 34.sp, fontWeight = FontWeight.Bold, letterSpacing = 4.sp)
                    Spacer(Modifier.height(4.dp))
                    Text(if (active != null) "Status: ${active!!.optString("status")}. Command and your unit leads were alerted." else "Press and hold to alert command", color = Color.White.copy(alpha = 0.85f), fontSize = 13.sp)
                }
            }
            if (active != null) { Spacer(Modifier.height(10.dp)); TextButton({ Engine.cancelSos() }) { Text("I am safe, cancel alert", color = Ink) } }
            Spacer(Modifier.height(8.dp))
            Text("An SOS sends your last known position if location access is granted, and opens a position share to command until the alert is resolved.", color = Dim, fontSize = 12.sp, lineHeight = 17.sp)
        }
        Card {
            Label("Duty status")
            Spacer(Modifier.height(12.dp))
            val on = me?.optInt("checked_in") == 1
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text(if (on) "Checked in" else "Checked out", color = Ink, fontSize = 17.sp, fontWeight = FontWeight.Medium)
                    Text("Visible to command and your unit", color = Dim, fontSize = 13.sp)
                }
                Switch(on, { Engine.action("/v1/checkin", JSONObject().put("state", if (on) "out" else "in")) }, colors = SwitchDefaults.colors(checkedTrackColor = Accent, checkedThumbColor = Bg, uncheckedTrackColor = Surface2, uncheckedBorderColor = Line))
            }
            Spacer(Modifier.height(14.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("available", "busy", "off_duty", "unreachable").forEach { a ->
                    val sel = me?.optString("availability") == a
                    Text(a.replace('_', ' '), color = if (sel) Bg else Dim, fontSize = 12.sp, maxLines = 1,
                        modifier = Modifier.clip(RoundedCornerShape(8.dp)).background(if (sel) Accent else Surface2).clickable { Engine.action("/v1/status", JSONObject().put("availability", a)) }.padding(horizontal = 10.dp, vertical = 7.dp))
                }
            }
        }
    }
}

// ---- Device -------------------------------------------------------------------------------------
@Composable
private fun Fact(k: String, v: String, color: Color = Ink) = Row(Modifier.fillMaxWidth().padding(vertical = 7.dp)) {
    Text(k, color = Dim, fontSize = 14.sp, modifier = Modifier.weight(1f)); Text(v, color = color, fontSize = 14.sp, fontWeight = FontWeight.Medium)
}

@Composable
fun Device() {
    val me by Engine.me
    val verdict by Engine.verdict
    val connected by Engine.connected
    var confirm by remember { mutableStateOf(false) }
    val posture = remember(verdict) { runCatching { Engine.posture() }.getOrNull() }
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(horizontal = 18.dp, vertical = 6.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        item { Card {
            Label("Personnel ID")
            Spacer(Modifier.height(8.dp))
            Text(fmtPid(Engine.pid), color = Accent, fontSize = 36.sp, fontFamily = Mono, fontWeight = FontWeight.SemiBold, letterSpacing = 2.sp)
            Spacer(Modifier.height(6.dp))
            Text(listOf(me?.optString("callsign"), me?.optString("name"), me?.optJSONObject("org")?.optString("name")).filter { !it.isNullOrEmpty() }.joinToString("  ·  "), color = Dim, fontSize = 14.sp)
        } }
        item { Card {
            Label("Protection on this device")
            Spacer(Modifier.height(8.dp))
            val lvl = posture?.optString("keyLevel") ?: "unknown"
            Fact("Login key", when (lvl) { "strongbox" -> "StrongBox secure element"; "tee" -> "Trusted execution environment"; "software" -> "Software only"; else -> "Unknown" }, if (lvl == "software" || lvl == "unknown") Amber else Accent)
            Fact("Key attestation", when (Engine.attestation) { "verified" -> "Verified by relay"; "software_only" -> "Software attested"; "untrusted_root" -> "Unrecognised root"; "invalid" -> "Rejected"; else -> "Not provided" }, if (Engine.attestation == "verified") Accent else Amber)
            Fact("Message protocol", "Signal (PQXDH, Double Ratchet)")
            Fact("Local database", "SQLCipher AES-256")
            Fact("Relay link", if (connected) "TLS 1.3, pinned authority" else "Offline", if (connected) Ink else Amber)
            Fact("Screen lock", if (posture?.optBoolean("deviceSecure") == true) "Set" else "Not set", if (posture?.optBoolean("deviceSecure") == true) Ink else Alert)
        } }
        item { AppLockCard() }
        item { Card {
            Label("Device check")
            Spacer(Modifier.height(8.dp))
            val f = verdict?.optJSONArray("findings")
            if (f == null) Text("Waiting for the relay to assess this device.", color = Dim, fontSize = 14.sp)
            else if (f.length() == 0) Text("No issues found.", color = Accent, fontSize = 14.sp)
            else for (i in 0 until f.length()) { val x = f.getJSONObject(i); val sev = x.optString("severity")
                Row(Modifier.padding(vertical = 6.dp), verticalAlignment = Alignment.Top) {
                    Box(Modifier.padding(top = 6.dp).size(7.dp).clip(CircleShape).background(when (sev) { "critical", "high" -> Alert; "medium", "low" -> Amber; else -> Dim }))
                    Spacer(Modifier.width(10.dp)); Text(x.optString("text"), color = Ink, fontSize = 14.sp, lineHeight = 20.sp)
                } }
            Spacer(Modifier.height(8.dp))
            Text("These checks are indicators, not proof. A fully compromised device can hide from them.", color = Dim, fontSize = 12.sp, lineHeight = 17.sp)
        } }
        item { OutlinedButton({ confirm = true }, modifier = Modifier.fillMaxWidth().height(50.dp), shape = RoundedCornerShape(12.dp), border = androidx.compose.foundation.BorderStroke(1.dp, Alert.copy(alpha = 0.6f))) { Text("Sign out and wipe this device", color = Alert) } }
        item { Spacer(Modifier.height(8.dp)) }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, containerColor = Surface1,
        title = { Text("Wipe this device?", color = Ink) },
        text = { Text("Keys, sessions and all messages on this phone are erased and the device is revoked at the relay. Command must issue a new enrolment code to use Sentinel here again.", color = Dim, fontSize = 14.sp, lineHeight = 20.sp) },
        confirmButton = { TextButton({ confirm = false; Engine.signOut() }) { Text("Wipe", color = Alert) } }, dismissButton = { TextButton({ confirm = false }) { Text("Cancel", color = Ink) } })
}
