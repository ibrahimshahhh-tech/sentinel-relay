# Project Sentinel: architecture

Sentinel is a prototype secure communications system for organised teams. This document
describes what is built, how the parts fit, and why each choice was made.

## Components

| Component | Location | Technology | Role |
|---|---|---|---|
| Mobile app | `android/` | Kotlin, Jetpack Compose | Personnel client: messaging, team, safety, device security |
| Encryption and identity | `android/.../core/Core.kt`, `backend/src/sdk/client.ts` | libsignal 0.107.0, Android Keystore, SQLCipher 4.20.0 | Keys, sessions, encrypted storage |
| Messaging engine | `android/.../core/Engine.kt` | OkHttp, WebSocket | Enrolment, login, send, receive, receipts, outbox |
| Relay (backend services) | `backend/src/` | Node 26 (TypeScript run directly), built-in SQLite, `ws` | Routing of ciphertext, key directory, organisation records |
| Organisation management | `backend/src/admin-api.ts` | HTTP on loopback only | Personnel, units, devices, policy, audit |
| Location services | `backend/src/device-api.ts`, `geo.ts` | | Consent-gated position sharing, geofences |
| Security monitoring | `backend/src/core.ts`, `posture.ts`, `attestation.ts` | | Incidents, anomaly detection, key attestation |
| Command dashboard | `dashboard/` | Static ES modules, no build step | Operator interface |
| Simulator | `backend/src/sim/run.ts` | Reference client | Simulated personnel for demonstrations |
| Tests | `backend/test/` | `node:test` | End-to-end tests against an isolated relay |
| Red team | `redteam/` | | Attack suite and scorecard (not yet built, see STATUS.md) |

## Two network planes

- **Device plane**: HTTPS and WebSocket on the LAN, port 8443, TLS 1.3 only, certificate
  issued by a private CA created on the relay machine (`npm run pki`).
- **Admin plane**: plain HTTP bound to 127.0.0.1, port 8470. The dashboard and the
  simulator control channel live here. It is not reachable from the network devices use.

Reason: an attacker on the device network has no route to administrative functions at all.

## Identity and enrolment

1. An administrator creates a personnel record. The relay assigns an 8-character
   personnel ID (Crockford base32, shown as `XXXX-XXXX`), in the spirit of a BBM PIN.
2. The administrator issues a single-use enrolment code, valid 15 minutes, stored only as
   a SHA-256 hash. It is shown as a link/QR: `sentinel://enrol?u=<relay>&ca=<CA hash>&t=<token>`.
3. The phone downloads the relay CA certificate and accepts it only if its SHA-256 equals
   the hash in the code. From then on it trusts that one authority and nothing else.
4. The phone generates, on the device:
   - an ECDSA P-256 login key inside the Android Keystore (StrongBox if present, else the
     TEE), non-exportable, created with an attestation challenge bound to this enrolment;
   - a Signal identity key, signed prekey, one-time prekeys and Kyber prekeys.
5. The relay verifies prekey signatures, a proof of possession of the login key, and the
   key attestation chain up to Google's hardware attestation roots.

Login is a signed single-use challenge. Sessions are bearer tokens valid 30 minutes, stored
as hashes, and checked on every request and every WebSocket frame.

Recovery is re-enrolment: command issues a new code, the old device is revoked, the
identity key changes, and every peer is told the security code changed. Message history
is not recoverable by design.

## Messaging

- **One to one**: Signal protocol through libsignal (PQXDH key agreement, Double Ratchet).
  Forward secrecy and post-compromise security come from the protocol.
- **Groups**: Signal Sender Keys. The sender key is distributed over the pairwise
  sessions and is replaced whenever group membership changes.
- **Payload**: JSON, padded to 160-byte buckets before encryption. Priority, expiry and
  receipts travel inside the ciphertext, so the relay cannot see them.
- **Attachments**: encrypted on the client with AES-256-GCM under a random key; the relay
  stores only the opaque blob; key and digest travel inside the encrypted message.
- **Queue**: the relay holds ciphertext for offline devices and deletes it on acknowledgement.
- **Contact consent**: a prekey bundle is released only to an accepted contact or a fellow
  group member, which also prevents strangers draining one-time prekeys.

What the relay can see: who sends to whom, when, and ciphertext size bucket. It cannot see
content. Sealed sender (hiding the sender from the relay) is not implemented.

## What administrators can and cannot do

Administrators manage people, devices, units and policy. No administrative endpoint
returns message bodies or attachment contents, and the relay has no keys to decrypt them.
Command can add a person to a command-managed unit or channel; when that happens every
member's app is notified and rotates its sender key, and the change is written to the
audit log. Private groups created by personnel cannot be modified from the dashboard.
Announcements from command are organisational broadcasts over TLS and are labelled in the
app as not end-to-end encrypted.

## Location

Positions are sent to the relay only while a share that the user started is active, and
only for the consented time window. The relay refuses positions otherwise. Visibility is
limited to the person's own unit and to commanders. SOS opens a high-rate share. Position
data shared with command is visible to the relay by design, because command must act on it.

## Local storage on the phone

SQLCipher database (AES-256). Its 32-byte random passphrase is stored only encrypted under
an AES-GCM key held in the Android Keystore. Backups and device-to-device transfer are
disabled for the app. Release builds set FLAG_SECURE.

## Audit

Every administrative and security-relevant action is appended to a hash-chained log. Any
edit or deletion breaks the chain and is reported by the verify function.
