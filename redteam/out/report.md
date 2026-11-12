# Sentinel red team run

Generated 2026-11-12T07:23:41.633Z by `node redteam/run.ts`. Target: isolated relay instances booted by redteam/run.ts (not the live demo relay).

Attacks: 42. Blocked: 42. Succeeded: 0. Inconclusive: 0. Skipped: 0.

A test counts as blocked only when the relay refused with the exact status and error code the design requires and a control showed the same action works for someone who is allowed. Errors are inconclusive, never blocked.

## Findings

### F-SESS-02 Logout leaves the live stream open (medium, fixed)

Test SESS-02. after POST /v1/logout the stream stayed open and was pushed envelope 7CSjYjJZxAzQHH8L

Impact: A logged-out token (for example one copied off a device before the user signed out) keeps a passive stream that is still pushed envelopes, receipts and SOS events until the session would have expired. Content stays end-to-end encrypted, but metadata and ciphertext keep flowing.

Remediation: On logout, revoke-others and session expiry, close every socket opened with that session; re-check the session before each push, not only on inbound frames.

Retest 2026-11-12T07:23:41.633Z: pass. stream closed after logout (code 4001); no envelope pushed

### F-AUD-02 Removing the newest audit entries is not detected (medium, fixed)

Test AUD-02. deleted the last 2 of 7 entries; verify still says ok with 5 entries

Impact: Someone with write access to the relay database can erase the latest actions (for example a device revocation or a duress cancel attempt) and the chain still verifies, because nothing records where the chain should end.

Remediation: Keep the head hash and entry count outside the audit table (meta row updated in the same transaction, and shown on the dashboard) and verify against it.

Retest 2026-11-12T07:23:41.633Z: pass. deleting the last 2 of 7 entries was detected

## Every attack

| Test | Category | Attack | Result | Evidence |
|---|---|---|---|---|
| AUTH-01 | Authentication | Call the device API with no token | pass | no token: 401 unauthenticated; control with a real token: 200 |
| AUTH-02 | Authentication | Call the device API with a forged token | pass | random 32-byte token: 401 unauthenticated |
| AUTH-03 | Authentication | Replay a used login challenge and signature | pass | first use issued a token; identical replay: 401 auth_failed |
| AUTH-04 | Authentication | Log in as Alice's device using Bob's key | pass | Bob's signature over Alice's challenge: 401 auth_failed |
| AUTH-05 | Authentication | Use a nonce issued for Alice's device to log Bob in | pass | nonce bound to another device: 401 auth_failed |
| AUTH-06 | Authentication | Guess login signatures repeatedly (brute force alarm) | pass | 6 bad signatures raised incident auth_bruteforce (severity high) for the device |
| AUTH-07 | Authentication | Reuse a single-use enrolment code | pass | first use enrolled; second use: 403 invalid_token |
| AUTH-08 | Authentication | Enrol a real person as a "simulated" device | pass | simulated platform for a real person: 403 invalid_token |
| SESS-01 | Sessions | Use a token after logging out | pass | after logout: 401 session_expired |
| SESS-02 | Sessions | Keep receiving pushed envelopes on an open stream after logging out | pass | stream closed after logout (code 4001); no envelope pushed |
| SESS-03 | Sessions | Suspended person keeps using their device | pass | stream closed (code 4003); token: 401 session_expired; new login: 401 auth_failed |
| SESS-04 | Sessions | Revoked device keeps its stream, token, login or queued mail | pass | stream closed code 4003; token 401 device_revoked; login 401 auth_failed; new mail 409 recipient_has_no_device; incident revoked_token_use: raised |
| SESS-05 | Sessions | Open the live stream with a bad token, or skip authentication | pass | forged token: closed 4000; frame before auth: closed 4000; control: every SDK client in this run opened its stream normally |
| ACL-01 | Authorisation | Fetch a stranger's key bundle | pass | stranger: 403 not_a_contact; accepted contact: 200 with a bundle |
| ACL-02 | Authorisation | Message a stranger | pass | stranger: 403 not_a_contact; contact: accepted |
| ACL-03 | Authorisation | Forge the sender of a message | pass | client-supplied "from" ignored; relay recorded the authenticated sender |
| ACL-04 | Authorisation | Replay a message id to deliver it twice | pass | second send answered dup:true; recipient queue holds 1 copy |
| ACL-05 | Authorisation | Drain a contact's one-time prekeys | pass | 4 more fetches returned one-time prekeys [2,3,null,null]; later fetches fall back to the signed and last-resort keys |
| ACL-06 | Authorisation | Harvest key bundles at speed (alarm and limit) | pass | 45 fetches: 5 refused 429 rate_limited; incident prekey_harvest raised |
| ACL-07 | Authorisation | Send into a group after being removed | pass | member: accepted; after removal: 403 not_a_member (raw API, not the SDK's local check) |
| ACL-08 | Authorisation | Change a group you do not own | pass | member editing: 403 owner_only; owner editing: accepted |
| ACL-09 | Authorisation | Pull a stranger into a new group | pass | group with a non-contact: 403 not_a_contact |
| ACL-10 | Authorisation | Read an attachment by guessing or traversing its id | pass | traversal and unknown ids: 404 each |
| ACL-11 | Authorisation | Fetch map tiles without a session | pass | no token: 401; with token: reaches the tile handler (404 for an out-of-range tile) |
| LOC-01 | Location consent | Upload positions without starting a share | pass | no share: 403 no_active_share |
| LOC-02 | Location consent | Backfill positions from before the share started | pass | of 3 points (1 h before the share, 1 h in the future, now) only the current one was stored |
| LOC-03 | Location consent | See a contact's live position without being in their unit or command | pass | plain contact: not in /team/locations, track 403; commander: sees it |
| LOC-04 | Location consent | Keep uploading after stopping the share | pass | after stop: 403 no_active_share |
| SOS-01 | Emergency | Cancel a duress alert from the device | pass | cancel answered ok (screen looks normal) but command still shows the alert active |
| SOS-02 | Emergency | Switch off location sharing while an SOS is open | pass | stop during SOS: 403 sos_active (the SOS share stays until the alert is cancelled or resolved) |
| E2E-01 | Confidentiality | Find message or attachment plaintext anywhere in the relay's files | pass | markers delivered and decrypted by Bob; scanned 12 relay files (database, WAL, blobs, logs): no plaintext |
| E2E-02 | Confidentiality | Tamper with ciphertext in the relay queue | pass | tampered envelope rejected by the recipient: invalid PreKey message: decryption failed |
| ADM-01 | Admin plane | Call the admin API without signing in | pass | no cookie: 401; signed-in admin: 200 |
| ADM-02 | Admin plane | Use a device session token on the admin API | pass | device token as bearer and as cookie: 401 |
| ADM-03 | Admin plane | Cross-site request forgery against a signed-in admin | pass | missing CSRF token: 403 csrf; foreign Origin: 403 origin |
| ADM-04 | Admin plane | Reach the admin plane from the local network | pass | 192.168.1.101:30740 refused the connection; 127.0.0.1:30740 answered 200 |
| ADM-05 | Admin plane | Admin console accepts a foreign Host header (DNS rebinding) | pass | Host: attacker.example: 421 bad_host; Host: 127.0.0.1:<port>: 200 |
| AUD-01 | Audit | Edit an audit entry in the database | pass | intact chain verified (5 entries); edited entry detected at seq 2 |
| AUD-02 | Audit | Delete the most recent audit entries | pass | deleting the last 2 of 7 entries was detected |
| ADM-06 | Admin plane | Guess the admin password (lockout) | pass | 5 wrong passwords: 401,401,401,401,401; the correct password is then refused (locked for 15 min) |
| TLS-01 | Transport | Connect to the device plane with TLS 1.2 or older | pass | TLS 1.3: ok TLSv1.3; TLS 1.0 to 1.2: err ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION |
| TLS-02 | Transport | Impersonate the relay with a certificate from another CA | pass | without the pinned Sentinel CA the handshake fails (err UNABLE_TO_VERIFY_LEAF_SIGNATURE); clients only trust the CA whose hash is in the enrolment link |

## Not tested

- Android app: on-device storage, screen capture, app lock, intent and deep link handling (needs the phone; not covered by this relay suite)
- Network attacker on the festival Wi-Fi (ARP spoofing, rogue access point) beyond the TLS checks above
- Cross-organisation isolation: one relay serves one organisation (bootstrap runs once), so there is no second tenant to attack
- Session expiry in real time (minimum policy TTL is 5 minutes)
- Device posture is self-reported by the app; only hardware key attestation is independently verified
- Denial of service beyond the per-endpoint rate limits checked here
- Dashboard front end (XSS, content security policy)
