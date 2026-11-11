# Project Sentinel: status, roadmap and unfinished features

Last updated 11 November 2026. This file is the honest list. If a feature is not marked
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

## Built but not yet verified on the device screen
Team directory, safety tab (SOS, duty status), group chat, security code comparison,
notifications while the app is closed, sign out and wipe. Installed; each needs a
screenshot check before it is shown. Dashboard items not exercised: audit paging, token
expiry state, personnel search, re-enabling a disabled administrator (no endpoint).

## Not built yet

| Feature | Note |
|---|---|
| iOS app | Cannot be built on this machine (no Xcode). Android only. |
| Location on the phone: live sharing, team map, route history, demo GPS replay | Relay side is done and tested; phone side not started. |
| App lock, biometric unlock, duress PIN | Not started. |
| QR scan for enrolment and for contact verification | Enrolment is by link; verification is by comparing the security code on screen. |
| Attachments, images, video, voice messages on the phone | Relay and reference client support encrypted blobs; phone UI not started. |
| Message expiry timers, low-bandwidth mode | Expiry field exists in the protocol; not enforced in the phone app. |
| Creating groups and managing contacts from the phone | Contact request works from the Team tab; group creation is dashboard or API only. |
| Emergency contact selection on the phone | API exists; no screen. |
| Red team suite and scorecard | Not built. An independent agent was started for it and was stopped by the AI provider's cyber safeguards before producing anything. No security score exists, and none should be quoted. The dashboard Security screen shows an empty state. |
| Device compatibility matrix | One physical device so far. Emulator runs on other API levels not done. |
| Play Integrity | Needs a Play Console project. Key attestation is used instead. |
| Sealed sender, multi-device, admin two-factor login | Not implemented. |
| Release build hardening check (FLAG_SECURE, R8) | Release build not yet produced or tested. |

## Roadmap, in order
1. Screen-verify the installed build; fix what the device shows.
2. Foreground service: background delivery, generic notifications.
3. Location: sharing service with visible indicator, team map (MapLibre, tiles through the relay), demo route replay marked SIMULATED.
4. App lock, biometrics, duress PIN.
5. Attachments and voice messages; QR enrolment and QR verification.
6. Dashboard review and fixes.
7. Independent red team run, findings, fixes, retest, scorecard.
8. Compatibility matrix on emulators; release build checks.
