// Android Key Attestation verification.
// The device's auth key is generated in the Android Keystore with an attestation
// challenge. The relay checks that the certificate chain is signed up to one of
// Google's published hardware attestation roots (fetched from
// https://android.googleapis.com/attestation/root on 2026-11-11 and stored next to
// this file), that the leaf carries the enrolled auth key, and that the challenge
// matches this enrolment. It then reads the KeyDescription extension.
//
// Limits, stated plainly: the certificate revocation status list is not consulted
// (the relay is designed to run offline), and attestation proves properties of the
// key and boot state at enrolment time only. It is evidence, not a guarantee.
import { X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';

const ROOT_SPKI: Buffer[] = (JSON.parse(readFileSync(new URL('./attestation-roots.json', import.meta.url), 'utf8')) as string[])
  .map((pem) => new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' }) as Buffer);

const KEY_DESCRIPTION_OID = Buffer.from([0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11]);

interface Tlv { cls: number; constructed: boolean; tag: number; value: Buffer; end: number }

// Strict, bounds-checked DER reader. Parsing only; no cryptography.
function readTlv(buf: Buffer, off: number): Tlv {
  if (off + 2 > buf.length) throw new Error('der: truncated');
  const first = buf[off++];
  const cls = first >> 6;
  const constructed = (first & 0x20) !== 0;
  let tag = first & 0x1f;
  if (tag === 0x1f) {
    tag = 0;
    let b: number;
    let n = 0;
    do {
      if (off >= buf.length || ++n > 4) throw new Error('der: bad tag');
      b = buf[off++];
      tag = (tag << 7) | (b & 0x7f);
    } while (b & 0x80);
  }
  if (off >= buf.length) throw new Error('der: truncated');
  let len = buf[off++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4 || off + n > buf.length) throw new Error('der: bad length');
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + buf[off++];
  }
  if (off + len > buf.length) throw new Error('der: overrun');
  return { cls, constructed, tag, value: buf.subarray(off, off + len), end: off + len };
}
function children(buf: Buffer): Tlv[] {
  const out: Tlv[] = [];
  let off = 0;
  while (off < buf.length) {
    const t = readTlv(buf, off);
    out.push(t);
    off = t.end;
    if (out.length > 512) throw new Error('der: too many elements');
  }
  return out;
}
const asInt = (t: Tlv): number => {
  if (t.value.length > 6) throw new Error('der: int too large');
  let n = 0;
  for (const b of t.value) n = n * 256 + b;
  return n;
};

function findExtension(certDer: Buffer, oid: Buffer): Buffer | null {
  const cert = readTlv(certDer, 0);
  const tbs = children(cert.value)[0];
  for (const f of children(tbs.value)) {
    if (f.cls === 2 && f.tag === 3) {
      const exts = readTlv(f.value, 0);
      for (const e of children(exts.value)) {
        const parts = children(e.value);
        if (parts[0]?.tag === 6 && parts[0].value.equals(oid)) return parts[parts.length - 1].value;
      }
    }
  }
  return null;
}

const SEC = ['software', 'tee', 'strongbox'];
const BOOT = ['verified', 'self_signed', 'unverified', 'failed'];

export interface AttestationResult {
  status: 'verified' | 'software_only' | 'untrusted_root' | 'invalid' | 'not_provided';
  reason?: string;
  securityLevel?: string;
  keymasterSecurityLevel?: string;
  attestationVersion?: number;
  verifiedBootState?: string;
  deviceLocked?: boolean;
  osVersion?: number;
  osPatchLevel?: number;
  chainLength?: number;
  revocationChecked: false;
}

export function verifyAttestation(chainDer: Buffer[], challenge: Buffer, expectedSpki: Buffer): AttestationResult {
  const base = { revocationChecked: false as const, chainLength: chainDer.length };
  try {
    const certs = chainDer.map((d) => new X509Certificate(d));
    for (let i = 0; i < certs.length - 1; i++) {
      if (!certs[i].verify(certs[i + 1].publicKey)) return { ...base, status: 'invalid', reason: `signature break at ${i}` };
    }
    const root = certs[certs.length - 1];
    if (!root.verify(root.publicKey)) return { ...base, status: 'invalid', reason: 'root not self-signed' };
    const leafSpki = certs[0].publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    if (!leafSpki.equals(expectedSpki)) return { ...base, status: 'invalid', reason: 'leaf key does not match enrolled auth key' };
    const ext = findExtension(chainDer[0], KEY_DESCRIPTION_OID);
    if (!ext) return { ...base, status: 'invalid', reason: 'no key description extension' };
    const kd = children(readTlv(ext, 0).value);
    if (kd.length < 8) return { ...base, status: 'invalid', reason: 'short key description' };
    const out: AttestationResult = {
      ...base, status: 'verified',
      attestationVersion: asInt(kd[0]),
      securityLevel: SEC[asInt(kd[1])] ?? 'unknown',
      keymasterSecurityLevel: SEC[asInt(kd[3])] ?? 'unknown',
    };
    if (!kd[4].value.equals(challenge)) return { ...out, status: 'invalid', reason: 'challenge mismatch' };
    for (const list of [kd[6], kd[7]]) {
      for (const f of children(list.value)) {
        if (f.cls !== 2) continue;
        if (f.tag === 704) {
          const rot = children(readTlv(f.value, 0).value);
          out.deviceLocked = rot[1]?.value[0] !== 0;
          out.verifiedBootState = BOOT[asInt(rot[2])] ?? 'unknown';
        } else if (f.tag === 705) out.osVersion = asInt(readTlv(f.value, 0));
        else if (f.tag === 706) out.osPatchLevel = asInt(readTlv(f.value, 0));
      }
    }
    const rootSpki = root.publicKey.export({ type: 'spki', format: 'der' }) as Buffer;
    if (!ROOT_SPKI.some((r) => r.equals(rootSpki))) return { ...out, status: 'untrusted_root', reason: 'chain does not end at a Google attestation root' };
    if (out.securityLevel === 'software') return { ...out, status: 'software_only', reason: 'key attested by software, not secure hardware' };
    return out;
  } catch (e) {
    return { ...base, status: 'invalid', reason: (e as Error).message.slice(0, 120) };
  }
}
