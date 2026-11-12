# Project Sentinel: status, roadmap and unfinished features

Last updated 12 November 2026. This file is the honest list. If a feature is not marked
verified here, do not demonstrate it as working.

## How to run the demonstration

```
cd backend
npm run pki          # once, and again with no arguments when the laptop's LAN address changes
npm start            # relay: devices on https://<lan-ip>:8443, dashboard on http://127.0.0.1:8470
npm run sim          # simulated personnel (add -- --autostart to begin patrol and radio traffic)
bash scripts/enrol-phone.sh   # issues a single-use code and opens it on the adb-connected phone
```

Dashboard sign-in is in `backend/data/admin-credentials.txt` (created on first run, readable
only by the owner, never committed). Phone and laptop must be on the same network.

## Verified

| Area | Evidence |
|---|---|
| Relay: enrolment, challenge login, key directory, E2EE routing, groups, attachments, offline queue, location consent, SOS, duress, revocation, re-enrolment, audit chain | `cd backend && npm test`: 15 of 15 pass |
| No plaintext on the relay | Test scans the relay database and blob files for known message markers |
| Phone enrolment on Samsung S25 Edge (SM-S937B, Android 17) | Relay record: attestation `verified`, security level `strongbox`, verified boot `verified` |
| Login key in StrongBox | Reported by the device and confirmed by the attestation certificate |
| Offline queue to the phone | 4 messages held while the phone slept |
| Simulated personnel | 8 clients enrolled and online through the real device API |
| Phone decrypts and displays E2EE messages from simulated personnel | Screenshot `~/Screenshots/sentinel/phone-messages.png`; relay shows receipts returned by the phone |
| Phone device security screen | Screenshot `~/Screenshots/sentinel/phone-chat-2.png` |
| Command dashboard, live map with simulated patrol on the live relay | Screenshot `~/Screenshots/sentinel/live-map.png`; other screens were checked by the build agent against an isolated relay (`dashboard-*.png`) |
| Phone Map tab: OpenStreetMap tiles through the relay, team markers, geofence rings | Screenshot `~/Screenshots/sentinel/phone-live-2.png` (11 Nov) |
| Phone location sharing: duration choice, demonstration position marked SIMULATED, "visible to command and your unit until", Stop sharing | Screenshot `~/Screenshots/sentinel/phone-live-3.png` |
| Phone Team tab: directory with roles, IDs, SIM badges, YOU marker | Screenshot `~/Screenshots/sentinel/phone-live-4.png` |
| Red team suite: 42 scripted attacks against isolated relays, 42 blocked, 2 findings fixed and retested | `node redteam/run.ts` on 12 Nov; `redteam/out/report.md`, `scorecard.json`. Scope limits below. |

## Built but not yet verified on the device screen
Safety tab (SOS, duress, duty status), group chat, security code comparison, notifications
while the app is closed, sign out and wipe, points from a real (non-demo) share reaching the
relay. Installed; each needs a screenshot check before it is shown. Dashboard items not
exercised: audit paging, token expiry state, personnel search, re-enabling a disabled
administrator (no endpoint).

## Built 12 Nov, not yet installed or verified on the phone
App lock (`core/Lock.kt`, `ui/LockUi.kt`, Device tab card): 6-digit PIN on an in-app keypad,
stored only as an HMAC under a non-exportable Keystore key; 5 free tries, then a lockout of
30 s doubling to 15 min that survives restarts, reboots and clock changes; fingerprint unlock
bound to a Keystore key that needs a strong biometric and dies when fingerprints change;
auto-lock after 0 s, 30 s, 1 min or 5 min in the background; Lock now. Duress PIN: unlocks
normally and silently sends `kind: duress` with the last known position, retrying every 10 s
(also across restarts) until the relay confirms; the phone then hides the SOS banner, the SOS
share and its own SOS marker. The lock is a gate in front of the interface: data at rest is
protected by SQLCipher with a Keystore-wrapped key whether or not the lock is on. A duress
unlock shows the real messages to whoever is watching.

Checks owed on the S25: set up, wrong PIN count and lockout, lockout after reboot, fingerprint
unlock, fingerprint invalidation, auto-lock timings, duress PIN raises an alert on the dashboard
with nothing visible on the phone, wipe clears the lock.

## Not built yet

| Feature | Note |
|---|---|
| iOS app | Cannot be built on this machine (no Xcode). Android only. |
| Route history on the phone | Relay endpoint `/v1/team/track/:pid` exists; no phone screen. |
| SOS position streaming | An SOS opens a share at the relay, but the phone sends only the last known position once; it does not start streaming for an SOS (or duress) share. |
| QR scan for enrolment and for contact verification | Enrolment is by link; verification is by comparing the security code on screen. |
| Attachments, images, video, voice messages on the phone | Relay and reference client support encrypted blobs; phone UI not started. |
| Message expiry timers, low-bandwidth mode | Expiry field exists in the protocol; not enforced in the phone app. |
| Creating groups and managing contacts from the phone | Contact request works from the Team tab; group creation is dashboard or API only. |
| Emergency contact selection on the phone | API exists; no screen. |
| Red team coverage of the phone app | The suite attacks the relay only. Not covered: on-device storage, screen capture, app lock, deep links, a hostile Wi-Fi network, the dashboard front end, cross-organisation isolation (one relay serves one organisation). Do not present the relay result as a score for the whole system. |
| Device compatibility matrix | One physical device so far. Emulator runs on other API levels not done. |
| Play Integrity | Needs a Play Console project. Key attestation is used instead. |
| Sealed sender, multi-device, admin two-factor login | Not implemented. |
| Release build hardening check (FLAG_SECURE, R8) | Release build not yet produced or tested. |

## Red team history
- 11 Nov: an earlier agent's report claimed "0 findings, STRONG". Not reliable: its scripts logged connection errors and unexplained refusals as passes, scanned a database file that does not exist, and claimed checks it never ran. Archived in `redteam/legacy/`.
- 12 Nov: new suite `redteam/run.ts`. A test passes only on the exact refusal the design requires plus a working control; errors are inconclusive. First run: 3 attacks succeeded.
  - F-SESS-02 (medium): after `/v1/logout` the open stream stayed open and was still pushed envelopes. Fixed: sockets remember their session and are closed on logout and revoke-others.
  - F-AUD-02 (medium): deleting the newest audit entries left a chain that still verified. Fixed: the chain head is anchored in `meta` and checked; the dashboard shows the head so it can be noted off the laptop. Someone who can also rewrite that row can still truncate.
  - ADM-05 was a false positive (Node `fetch` drops a custom Host header; the relay's guard answers 421). Test corrected, not counted as a finding.
  - Rerun: 42 of 42 blocked, `npm test` 15 of 15.

## Roadmap, in order
1. Install and verify app lock, biometrics, duress PIN on the S25 (built 12 Nov).
2. Screen-verify Safety tab, group chat, notifications while closed, sign out and wipe.
3. Attachments and voice messages; QR enrolment and QR verification.
4. Group creation and emergency contacts on the phone.
5. Dashboard review and fixes.
6. Red team of the phone app (storage, lock, capture, deep links).
7. Compatibility matrix on emulators; release build checks.
