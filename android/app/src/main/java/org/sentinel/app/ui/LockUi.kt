package org.sentinel.app.ui

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.Backspace
import androidx.compose.material.icons.outlined.Fingerprint
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.delay
import org.sentinel.app.core.Engine
import org.sentinel.app.core.Lock

/** Digit keypad drawn by the app, so no system keyboard ever sees or learns the PIN. */
@Composable
fun PinPad(title: String, sub: String, error: String?, enabled: Boolean = true, extra: (@Composable () -> Unit)? = null, onPin: (String) -> Unit) {
    var pin by remember { mutableStateOf("") }
    LaunchedEffect(error) { if (error != null) pin = "" }
    Column(Modifier.fillMaxSize().background(Bg).systemBarsPadding().padding(horizontal = 32.dp, vertical = 24.dp), horizontalAlignment = Alignment.CenterHorizontally) {
        Spacer(Modifier.weight(1f))
        Icon(Icons.Outlined.Lock, null, tint = Accent, modifier = Modifier.size(30.dp))
        Spacer(Modifier.height(16.dp))
        Text(title, color = Ink, fontSize = 22.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
        Spacer(Modifier.height(6.dp))
        Text(sub, color = Dim, fontSize = 14.sp, textAlign = TextAlign.Center, lineHeight = 20.sp)
        Spacer(Modifier.height(28.dp))
        Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            repeat(Lock.PIN_LEN) { i ->
                Box(Modifier.size(14.dp).clip(CircleShape).background(if (i < pin.length) Accent else Bg).border(1.5.dp, if (i < pin.length) Accent else Line, CircleShape))
            }
        }
        Spacer(Modifier.height(18.dp))
        Text(error ?: " ", color = Alert, fontSize = 13.sp, textAlign = TextAlign.Center, modifier = Modifier.heightIn(min = 36.dp))
        Spacer(Modifier.weight(1f))
        val keys = listOf("1", "2", "3", "4", "5", "6", "7", "8", "9", "bio", "0", "del")
        for (row in keys.chunked(3)) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                for (k in row) {
                    Box(Modifier.size(76.dp).clip(CircleShape).then(if (k.length == 1) Modifier.background(Surface1).border(1.dp, Line, CircleShape) else Modifier)
                        .clickable(enabled = enabled && (k != "bio" || extra != null)) {
                            when (k) {
                                "del" -> pin = pin.dropLast(1)
                                "bio" -> {}
                                else -> if (pin.length < Lock.PIN_LEN) { pin += k; if (pin.length == Lock.PIN_LEN) { val p = pin; pin = ""; onPin(p) } }
                            }
                        }, contentAlignment = Alignment.Center) {
                        when (k) {
                            "del" -> Icon(Icons.AutoMirrored.Outlined.Backspace, "Delete", tint = Dim)
                            "bio" -> extra?.invoke()
                            else -> Text(k, color = if (enabled) Ink else Dim, fontSize = 26.sp, fontWeight = FontWeight.Medium)
                        }
                    }
                }
            }
            Spacer(Modifier.height(12.dp))
        }
        Spacer(Modifier.height(8.dp))
    }
}

private fun fmtWait(ms: Long): String { val s = (ms + 999) / 1000; return if (s >= 60) "${s / 60} min ${s % 60} s" else "$s s" }

@Composable
fun LockScreen() {
    val act = LocalContext.current as? FragmentActivity
    var error by remember { mutableStateOf<String?>(null) }
    var remaining by remember { mutableLongStateOf(Lock.lockoutRemainingMs()) }
    val bio by Lock.bioEnabled
    LaunchedEffect(Lock.lockedUntil.longValue) {
        while (true) { remaining = Lock.lockoutRemainingMs(); if (remaining <= 0) break; delay(500) }
    }
    fun promptBio() {
        val a = act ?: return
        val c = Lock.bioCipher()
        if (c == null) { error = "The fingerprints on this phone changed, so fingerprint unlock was turned off. Use your PIN."; return }
        val prompt = BiometricPrompt(a, ContextCompat.getMainExecutor(a), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (!Lock.bioUnlock(result.cryptoObject?.cipher)) error = "Fingerprint not accepted. Use your PIN."
            }
            override fun onAuthenticationError(code: Int, msg: CharSequence) {
                if (code != BiometricPrompt.ERROR_USER_CANCELED && code != BiometricPrompt.ERROR_NEGATIVE_BUTTON && code != BiometricPrompt.ERROR_CANCELED) error = msg.toString()
            }
        })
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle("Unlock Sentinel").setNegativeButtonText("Use PIN")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build(), BiometricPrompt.CryptoObject(c))
    }
    LaunchedEffect(Unit) { if (bio) promptBio() }
    val out = remaining > 0
    PinPad(
        title = "Sentinel is locked",
        sub = if (out) "Too many wrong PINs. Try again in ${fmtWait(remaining)}." else "Enter your PIN" + if (bio) " or use your fingerprint." else ".",
        error = error, enabled = !out,
        extra = if (bio) ({ Icon(Icons.Outlined.Fingerprint, "Fingerprint", tint = Accent, modifier = Modifier.size(30.dp).clickable { promptBio() }) }) else null,
    ) { pin ->
        when (Lock.check(pin)) {
            Lock.Result.OK -> error = null
            Lock.Result.DURESS -> { error = null; Engine.raiseDuress() }
            Lock.Result.LOCKED_OUT -> error = null
            Lock.Result.WRONG -> {
                val f = Lock.failures.intValue
                error = if (Lock.lockoutRemainingMs() > 0) "Wrong PIN." else "Wrong PIN. ${5 - f} ${if (5 - f == 1) "try" else "tries"} before a timed lockout."
            }
        }
    }
}

// ---- Settings (Device tab) ------------------------------------------------------------------
private enum class Flow { NONE, SET_PIN, CONFIRM_PIN, ASK_DURESS, SET_DURESS, CONFIRM_DURESS, VERIFY_FOR_CHANGE, VERIFY_FOR_OFF }

@Composable
fun AppLockCard() {
    val on by Lock.configured
    val bio by Lock.bioEnabled
    val duress by Lock.hasDuress
    val timeout = Lock.timeoutSec.intValue
    val ctx = LocalContext.current
    val bioAvailable = remember { BiometricManager.from(ctx).canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS }
    var flow by remember { mutableStateOf(Flow.NONE) }
    var first by remember { mutableStateOf("") }
    var unlockPin by remember { mutableStateOf("") }
    var err by remember { mutableStateOf<String?>(null) }
    var info by remember { mutableStateOf<String?>(null) }

    Card {
        Label("App lock", if (on) Dim else Amber)
        Spacer(Modifier.height(8.dp))
        if (!on) {
            Text("Off. Anyone holding this phone unlocked can open Sentinel.", color = Ink, fontSize = 14.sp, lineHeight = 20.sp)
            Spacer(Modifier.height(12.dp))
            Button({ err = null; first = ""; flow = Flow.SET_PIN }, shape = RoundedCornerShape(10.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) { Text("Set up app lock", fontWeight = FontWeight.SemiBold) }
        } else {
            Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("PIN", color = Dim, fontSize = 14.sp, modifier = Modifier.weight(1f)); Text("On, ${Lock.PIN_LEN} digits", color = Accent, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            }
            Row(Modifier.fillMaxWidth().padding(vertical = 2.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("Fingerprint", color = Dim, fontSize = 14.sp)
                    if (!bioAvailable) Text("No strong fingerprint set up on this phone", color = Dim, fontSize = 12.sp)
                }
                Switch(bio, { v -> if (v) { if (!Lock.enableBio()) info = "Fingerprint unlock needs Android 11 or later." } else Lock.disableBio() }, enabled = bioAvailable,
                    colors = SwitchDefaults.colors(checkedTrackColor = Accent, checkedThumbColor = Bg, uncheckedTrackColor = Surface2, uncheckedBorderColor = Line))
            }
            Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("Duress PIN", color = Dim, fontSize = 14.sp, modifier = Modifier.weight(1f))
                Text(if (duress) "Set" else "Not set", color = if (duress) Accent else Dim, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            }
            Spacer(Modifier.height(6.dp))
            Text("Lock after leaving the app", color = Dim, fontSize = 13.sp)
            Spacer(Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Lock.TIMEOUTS.forEach { t ->
                    val sel = t == timeout
                    Text(when (t) { 0 -> "at once"; 30 -> "30 s"; 60 -> "1 min"; else -> "${t / 60} min" }, color = if (sel) Bg else Dim, fontSize = 12.sp,
                        modifier = Modifier.clip(RoundedCornerShape(8.dp)).background(if (sel) Accent else Surface2).clickable { Lock.setTimeout(t) }.padding(horizontal = 10.dp, vertical = 7.dp))
                }
            }
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton({ err = null; flow = Flow.VERIFY_FOR_CHANGE }) { Text("Change PINs", color = Accent) }
                TextButton({ Lock.lockNow() }) { Text("Lock now", color = Ink) }
                TextButton({ err = null; flow = Flow.VERIFY_FOR_OFF }) { Text("Turn off", color = Alert) }
            }
        }
        Spacer(Modifier.height(6.dp))
        Text("A duress PIN opens Sentinel as normal and silently alerts command that you are being forced. Nothing on this screen shows that an alert was sent. Your messages are still shown, so the person forcing you sees the real app.",
            color = Dim, fontSize = 12.sp, lineHeight = 17.sp)
        info?.let { Spacer(Modifier.height(6.dp)); Text(it, color = Amber, fontSize = 12.sp) }
    }

    if (flow != Flow.NONE) Dialog(onDismissRequest = { flow = Flow.NONE }, properties = DialogProperties(usePlatformDefaultWidth = false)) {
        Box(Modifier.fillMaxSize().background(Bg)) {
            when (flow) {
                Flow.VERIFY_FOR_CHANGE, Flow.VERIFY_FOR_OFF -> PinPad("Enter your current PIN", if (flow == Flow.VERIFY_FOR_OFF) "to turn app lock off" else "to choose new PINs", err) { p ->
                    when (Lock.check(p, unlocks = false)) {
                        Lock.Result.OK -> { err = null; if (flow == Flow.VERIFY_FOR_OFF) { Lock.disable(); flow = Flow.NONE } else { first = ""; flow = Flow.SET_PIN } }
                        // Under duress, comply on screen and alert command.
                        Lock.Result.DURESS -> { Engine.raiseDuress(); err = null; if (flow == Flow.VERIFY_FOR_OFF) { Lock.disable(); flow = Flow.NONE } else { first = ""; flow = Flow.SET_PIN } }
                        Lock.Result.LOCKED_OUT -> err = "Locked out. Try again in ${fmtWait(Lock.lockoutRemainingMs())}."
                        Lock.Result.WRONG -> err = "Wrong PIN."
                    }
                }
                Flow.SET_PIN -> PinPad("Choose a ${Lock.PIN_LEN}-digit PIN", "You will enter it every time Sentinel locks.", err) { p ->
                    val problem = Lock.pinProblem(p)
                    if (problem != null) err = problem else { first = p; err = null; flow = Flow.CONFIRM_PIN }
                }
                Flow.CONFIRM_PIN -> PinPad("Enter the PIN again", "", err) { p ->
                    if (p != first) { err = "The PINs did not match. Start again."; flow = Flow.SET_PIN }
                    else { unlockPin = p; err = null; flow = Flow.ASK_DURESS }
                }
                Flow.ASK_DURESS -> Column(Modifier.fillMaxSize().systemBarsPadding().padding(32.dp), verticalArrangement = Arrangement.Center) {
                    Text("Add a duress PIN?", color = Ink, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
                    Spacer(Modifier.height(10.dp))
                    Text("A second PIN for when someone forces you to open the app. It unlocks Sentinel normally and silently sends a duress alert, with your last known position, to command and your unit leads. The alert cannot be cancelled from this phone.",
                        color = Dim, fontSize = 14.sp, lineHeight = 20.sp)
                    Spacer(Modifier.height(24.dp))
                    Button({ err = null; flow = Flow.SET_DURESS }, Modifier.fillMaxWidth().height(50.dp), shape = RoundedCornerShape(12.dp), colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg)) { Text("Add a duress PIN", fontWeight = FontWeight.SemiBold) }
                    Spacer(Modifier.height(10.dp))
                    OutlinedButton({ err = Lock.setPins(unlockPin, null); if (err == null) flow = Flow.NONE else flow = Flow.SET_PIN }, Modifier.fillMaxWidth().height(50.dp), shape = RoundedCornerShape(12.dp)) { Text("Not now", color = Ink) }
                    err?.let { Spacer(Modifier.height(12.dp)); Text(it, color = Alert, fontSize = 13.sp) }
                }
                Flow.SET_DURESS -> PinPad("Choose a duress PIN", "Different from your PIN. Remember it: it is never shown again.", err) { p ->
                    if (p == unlockPin) err = "It must be different from your PIN." else { first = p; err = null; flow = Flow.CONFIRM_DURESS }
                }
                Flow.CONFIRM_DURESS -> PinPad("Enter the duress PIN again", "", err) { p ->
                    if (p != first) { err = "The duress PINs did not match. Start again."; flow = Flow.SET_DURESS }
                    else { val e = Lock.setPins(unlockPin, p); if (e == null) flow = Flow.NONE else { err = e; flow = Flow.SET_PIN } }
                }
                Flow.NONE -> {}
            }
        }
    }
}
