// Small shared helpers. No cryptographic constructions live here: only calls into
// node:crypto primitives (CSPRNG, SHA-256, scrypt, constant-time compare).
import { randomBytes, createHash, scryptSync, timingSafeEqual } from 'node:crypto';

export const now = (): number => Date.now();
export const b64 = (b: Uint8Array | Buffer): string => Buffer.from(b).toString('base64');
export const unb64 = (s: string): Buffer => Buffer.from(s, 'base64');
export const sha256 = (b: string | Uint8Array): Buffer => createHash('sha256').update(b).digest();
export const sha256hex = (b: string | Uint8Array): string => sha256(b).toString('hex');
export const randomToken = (bytes = 32): string => randomBytes(bytes).toString('base64url');
export const randomId = (bytes = 12): string => randomBytes(bytes).toString('hex');

// Personnel ID: 8 characters, Crockford base32 (no I, L, O, U), shown as XXXX-XXXX.
// 40 bits from the CSPRNG; the server checks for collisions before assigning.
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
export function newPid(): string {
  const r = randomBytes(8);
  let s = '';
  for (let i = 0; i < 8; i++) s += CROCKFORD[r[i] & 31];
  return s;
}
export const fmtPid = (p: string): string => `${p.slice(0, 4)}-${p.slice(4)}`;
export const normPid = (p: unknown): string | null => {
  if (typeof p !== 'string') return null;
  const s = p.toUpperCase().replace(/[^0-9A-Z]/g, '');
  return /^[0-9A-HJKMNP-TV-Z]{8}$/.test(s) ? s : null;
};

export function hashPassword(pw: string): string {
  const salt = randomBytes(16);
  const N = 1 << 15;
  const h = scryptSync(pw, salt, 32, { N, r: 8, p: 1, maxmem: 128 * N * 8 * 2 });
  return `scrypt$15$${salt.toString('base64')}$${h.toString('base64')}`;
}
export function verifyPassword(pw: string, stored: string): boolean {
  const p = stored.split('$');
  if (p.length !== 4 || p[0] !== 'scrypt') return false;
  const N = 1 << Number(p[1]);
  const salt = Buffer.from(p[2], 'base64');
  const want = Buffer.from(p[3], 'base64');
  const got = scryptSync(pw, salt, want.length, { N, r: 8, p: 1, maxmem: 128 * N * 8 * 2 });
  return timingSafeEqual(got, want);
}

export class HttpError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string, message?: string) {
    super(message ?? code);
    this.status = status;
    this.code = code;
  }
}
export const bad = (code: string, msg?: string) => new HttpError(400, code, msg);
export const forbidden = (code = 'forbidden') => new HttpError(403, code);
export const notFound = (code = 'not_found') => new HttpError(404, code);

// Input validation helpers. Every external field goes through one of these.
export function str(v: unknown, name: string, max = 256, min = 1): string {
  if (typeof v !== 'string' || v.length < min || v.length > max) throw bad('invalid_field', name);
  return v;
}
export function optStr(v: unknown, name: string, max = 256): string | null {
  if (v === undefined || v === null || v === '') return null;
  return str(v, name, max, 0);
}
export function int(v: unknown, name: string, min = 0, max = Number.MAX_SAFE_INTEGER): number {
  if (typeof v !== 'number' || !Number.isInteger(v) || v < min || v > max) throw bad('invalid_field', name);
  return v;
}
export function num(v: unknown, name: string, min: number, max: number): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max) throw bad('invalid_field', name);
  return v;
}
export function b64field(v: unknown, name: string, maxBytes: number, minBytes = 1): Buffer {
  if (typeof v !== 'string' || v.length > Math.ceil(maxBytes / 3) * 4 + 4 || !/^[A-Za-z0-9+/]*={0,2}$/.test(v)) {
    throw bad('invalid_field', name);
  }
  const b = Buffer.from(v, 'base64');
  if (b.length < minBytes || b.length > maxBytes) throw bad('invalid_field', name);
  return b;
}
export function oneOf<T extends string>(v: unknown, name: string, allowed: readonly T[]): T {
  if (typeof v !== 'string' || !allowed.includes(v as T)) throw bad('invalid_field', name);
  return v as T;
}

// Fixed-window rate limiter held in memory. Keys are (class, subject).
export class RateLimiter {
  private hits = new Map<string, { n: number; reset: number }>();
  check(key: string, limit: number, windowMs: number): boolean {
    const t = now();
    const e = this.hits.get(key);
    if (!e || e.reset <= t) {
      this.hits.set(key, { n: 1, reset: t + windowMs });
      return true;
    }
    e.n++;
    return e.n <= limit;
  }
  sweep(): void {
    const t = now();
    for (const [k, e] of this.hits) if (e.reset <= t) this.hits.delete(k);
  }
  reset(): void {
    this.hits.clear();
  }
}

export function haversineM(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371000;
  const toR = Math.PI / 180;
  const dLat = (lat2 - lat1) * toR;
  const dLon = (lon2 - lon1) * toR;
  const a = Math.sin(dLat / 2) ** 2 + Math.cos(lat1 * toR) * Math.cos(lat2 * toR) * Math.sin(dLon / 2) ** 2;
  return 2 * R * Math.asin(Math.sqrt(a));
}

// Log lines never carry message bodies, tokens or key material. Callers pass
// identifiers and counts only; this function is the single place output is written.
export function log(event: string, fields: Record<string, string | number | boolean | null | undefined> = {}): void {
  const parts = Object.entries(fields).map(([k, v]) => `${k}=${v}`);
  process.stdout.write(`${new Date().toISOString()} ${event} ${parts.join(' ')}\n`);
}
