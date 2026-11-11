# Project Sentinel: threat model

No system is impossible to compromise. This document states what Sentinel defends against,
how, and where it does not.

## Assets
Message content and attachments; identity and session keys; personnel positions;
organisational structure; the integrity of alerts (SOS, duress) and of the audit log.

## Adversaries and outcomes

| Adversary | Capability | Outcome |
|---|---|---|
| Network attacker on the LAN or path | Read, modify, replay traffic | Sees TLS 1.3 only. Cannot impersonate the relay without the private CA key. Replayed ciphertext is rejected by the ratchet; replayed login challenges are single-use. |
| Compromised or malicious relay | Full control of the server and database | Cannot read message or attachment content. Can see metadata, drop or delay messages, and add members to command-managed groups (visible to members and audited). Can read positions shared with command. |
| Curious administrator | Legitimate dashboard access | No path to conversation content. Actions are audited in a tamper-evident log. |
| Thief with a locked phone | Physical possession | Database is encrypted; the login key is hardware-bound and cannot be copied off the device. Command can revoke the device, which wipes it when next online and cuts it off immediately at the relay. |
| Thief with an unlocked phone | Uses the app directly | Not yet defended: the in-app lock, biometric gate and duress PIN are not built. Device revocation is the current control. |
| Malware or root on the device | Reads app memory, hooks the app | Out of reach of any app-level control. Root and tamper indicators are reported, with the stated limit that a fully compromised device can hide. Key attestation is the only server-verified signal. Post-compromise security limits how long a stolen session key stays useful. |
| Stolen enrolment code | Intercepts the QR or link | Code is single-use and expires in 15 minutes. If used by an attacker first, the genuine enrolment fails and the audit log shows the enrolled device. |
| Other organisation member | Valid account | Cannot fetch keys of, or message, someone who has not accepted them and shares no group. Cannot see positions outside their unit. |

## Known limits (not defended)
- Metadata: the relay knows the social graph and timing.
- Traffic analysis by a network observer.
- A malicious relay performing a key substitution for a contact who has never been
  verified. Defence is the security code comparison in the app; QR scanning is not built.
- Message expiry is enforced by the receiving client, so a modified client can keep content.
- Attestation revocation lists are not consulted (the relay is designed to run offline).
- One device per person. Multi-device is not implemented.
- Self-reported device posture can be forged by a compromised device.

## Cryptography used
Nothing here is home-made. Signal protocol via libsignal 0.107.0; AES-256-GCM, ECDSA P-256,
SHA-256 and scrypt from the platform libraries; SQLCipher for storage; TLS 1.3.
