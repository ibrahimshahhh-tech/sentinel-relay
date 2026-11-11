// Reference Sentinel client for Node. Used by the simulated personnel, the end-to-end
// tests and the red team harness. It speaks exactly the protocol the Android app
// speaks: libsignal sessions (PQXDH + Double Ratchet) for one-to-one traffic, Sender
// Keys for groups, AES-256-GCM for attachment blobs, ECDSA P-256 challenge login.
import https from 'node:https';
import { EventEmitter } from 'node:events';
import {
  generateKeyPairSync, createPrivateKey, sign as cryptoSign, randomBytes, randomUUID, createCipheriv, createDecipheriv,
  createHash, type KeyObject,
} from 'node:crypto';
import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import WebSocket from 'ws';
import * as S from '@signalapp/libsignal-client';

const LAST_RESORT_KYBER_ID = 0xffffff;
const b64 = (b: Uint8Array) => Buffer.from(b).toString('base64');
const unb64 = (s: string) => Buffer.from(s, 'base64');

export type Priority = 'routine' | 'priority' | 'immediate' | 'flash';
export interface FileRef { blob: string; key: string; sha256: string; size: number; mime: string; name: string; kind: 'image' | 'video' | 'voice' | 'doc'; dur?: number }
export interface Payload {
  v: 1; id: string; ts: number; k: string; body?: string; pri?: Priority; exp?: number; g?: string;
  file?: FileRef; loc?: { lat: number; lon: number; acc?: number; sim?: boolean };
  rcpt?: { ids: string[]; type: 'delivered' | 'read' }; skdm?: string; dist?: string; epoch?: number;
}
export interface Incoming { from: string; group: string | null; payload: Payload; serverTs: number; envelopeId: string }

// Signal-style padding: 0x80 terminator then zeros up to a 160-byte boundary, so
// ciphertext length reveals only a size bucket.
export function pad(plain: Buffer): Buffer {
  const len = Math.ceil((plain.length + 1) / 160) * 160;
  const out = Buffer.alloc(len);
  plain.copy(out);
  out[plain.length] = 0x80;
  return out;
}
export function unpad(padded: Uint8Array): Buffer {
  let i = padded.length - 1;
  while (i >= 0 && padded[i] === 0) i--;
  if (i < 0 || padded[i] !== 0x80) throw new Error('bad padding');
  return Buffer.from(padded.subarray(0, i));
}

export function encryptBlob(plain: Buffer): { blob: Buffer; key: Buffer; sha256: string } {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key, iv);
  const blob = Buffer.concat([iv, c.update(plain), c.final(), c.getAuthTag()]);
  return { blob, key, sha256: createHash('sha256').update(blob).digest('base64') };
}
export function decryptBlob(blob: Buffer, key: Buffer, sha256: string): Buffer {
  if (createHash('sha256').update(blob).digest('base64') !== sha256) throw new Error('attachment digest mismatch');
  const d = createDecipheriv('aes-256-gcm', key, blob.subarray(0, 12));
  d.setAuthTag(blob.subarray(blob.length - 16));
  return Buffer.concat([d.update(blob.subarray(12, blob.length - 16)), d.final()]);
}

// ---- Key stores (in memory, optionally persisted to a 0600 JSON file) -------------------
interface State {
  baseUrl: string; pid: string; deviceId: string; name: string; callsign: string; role: string;
  authKeyPem: string; identity: string; registrationId: number;
  sessions: Record<string, string>; identities: Record<string, string>; preKeys: Record<string, string>;
  signedPreKeys: Record<string, string>; kyberPreKeys: Record<string, string>; senderKeys: Record<string, string>;
  nextPreKeyId: number; nextKyberId: number;
  groupSend: Record<string, { epoch: number; dist: string; to: string[] }>;
  verified: Record<string, boolean>;
}

class Stores {
  st: State;
  onIdentityChange: (pid: string) => void = () => {};
  session: S.SessionStore;
  identity: S.IdentityKeyStore;
  prekey: S.PreKeyStore;
  signed: S.SignedPreKeyStore;
  kyber: S.KyberPreKeyStore;
  sender: S.SenderKeyStore;
  constructor(st: State) {
    this.st = st;
    const self = this;
    this.session = new (class extends S.SessionStore {
      async saveSession(a: S.ProtocolAddress, r: S.SessionRecord) { st.sessions[a.toString()] = b64(r.serialize()); }
      async getSession(a: S.ProtocolAddress) { const v = st.sessions[a.toString()]; return v ? S.SessionRecord.deserialize(unb64(v)) : null; }
      async getExistingSessions(as: S.ProtocolAddress[]) { return as.map((a) => S.SessionRecord.deserialize(unb64(st.sessions[a.toString()]))); }
    })();
    this.identity = new (class extends S.IdentityKeyStore {
      async getIdentityKey() { return S.IdentityKeyPair.deserialize(unb64(st.identity)).privateKey; }
      async getLocalRegistrationId() { return st.registrationId; }
      async saveIdentity(a: S.ProtocolAddress, key: S.PublicKey) {
        const cur = st.identities[a.name()];
        const next = b64(key.serialize());
        st.identities[a.name()] = next;
        if (cur && cur !== next) { st.verified[a.name()] = false; self.onIdentityChange(a.name()); return S.IdentityChange.ReplacedExisting; }
        return S.IdentityChange.NewOrUnchanged;
      }
      // Trust on first use. A changed key is accepted but reported, and clears verification.
      async isTrustedIdentity() { return true; }
      async getIdentity(a: S.ProtocolAddress) { const v = st.identities[a.name()]; return v ? S.PublicKey.deserialize(unb64(v)) : null; }
    })();
    this.prekey = new (class extends S.PreKeyStore {
      async savePreKey(id: number, r: S.PreKeyRecord) { st.preKeys[id] = b64(r.serialize()); }
      async getPreKey(id: number) { const v = st.preKeys[id]; if (!v) throw new Error('no prekey'); return S.PreKeyRecord.deserialize(unb64(v)); }
      async removePreKey(id: number) { delete st.preKeys[id]; }
    })();
    this.signed = new (class extends S.SignedPreKeyStore {
      async saveSignedPreKey(id: number, r: S.SignedPreKeyRecord) { st.signedPreKeys[id] = b64(r.serialize()); }
      async getSignedPreKey(id: number) { const v = st.signedPreKeys[id]; if (!v) throw new Error('no signed prekey'); return S.SignedPreKeyRecord.deserialize(unb64(v)); }
    })();
    this.kyber = new (class extends S.KyberPreKeyStore {
      async saveKyberPreKey(id: number, r: S.KyberPreKeyRecord) { st.kyberPreKeys[id] = b64(r.serialize()); }
      async getKyberPreKey(id: number) { const v = st.kyberPreKeys[id]; if (!v) throw new Error('no kyber prekey'); return S.KyberPreKeyRecord.deserialize(unb64(v)); }
      async markKyberPreKeyUsed(id: number) { if (id !== LAST_RESORT_KYBER_ID) delete st.kyberPreKeys[id]; }
    })();
    this.sender = new (class extends S.SenderKeyStore {
      async saveSenderKey(a: S.ProtocolAddress, dist: string, r: S.SenderKeyRecord) { st.senderKeys[`${a.toString()}|${dist}`] = b64(r.serialize()); }
      async getSenderKey(a: S.ProtocolAddress, dist: string) { const v = st.senderKeys[`${a.toString()}|${dist}`]; return v ? S.SenderKeyRecord.deserialize(unb64(v)) : null; }
    })();
  }
}

export interface ClientOpts { baseUrl: string; caPem: string | Buffer; statePath?: string }

export class SentinelClient extends EventEmitter {
  st!: State;
  stores!: Stores;
  private agent: https.Agent;
  private caPem: string | Buffer;
  private statePath?: string;
  token: string | null = null;
  tokenExp = 0;
  ws: WebSocket | null = null;
  private closed = false;
  private chain: Promise<unknown> = Promise.resolve();
  private groups = new Map<string, any>();
  private pendingSends = new Map<string, { resolve: (v: any) => void; reject: (e: Error) => void }>();
  private authKey!: KeyObject;

  constructor(opts: ClientOpts) {
    super();
    this.caPem = opts.caPem;
    this.statePath = opts.statePath;
    this.agent = new https.Agent({ ca: opts.caPem, keepAlive: true, minVersion: 'TLSv1.3' });
    this.baseUrl = opts.baseUrl;
  }
  baseUrl: string;

  get pid() { return this.st.pid; }
  private addr(pid: string) { return S.ProtocolAddress.new(pid, 1); }
  private get self() { return this.addr(this.st.pid); }

  // Serialise all ratchet operations: libsignal state must not be advanced concurrently.
  private lock<T>(fn: () => Promise<T>): Promise<T> {
    const p = this.chain.then(fn, fn);
    this.chain = p.catch(() => {});
    return p;
  }

  save(): void {
    if (!this.statePath) return;
    mkdirSync(dirname(this.statePath), { recursive: true, mode: 0o700 });
    writeFileSync(this.statePath, JSON.stringify(this.st), { mode: 0o600 });
  }

  static load(opts: ClientOpts): SentinelClient | null {
    if (!opts.statePath || !existsSync(opts.statePath)) return null;
    const c = new SentinelClient(opts);
    c.st = JSON.parse(readFileSync(opts.statePath, 'utf8'));
    c.st.baseUrl = opts.baseUrl;
    c.init();
    return c;
  }

  private init(): void {
    this.stores = new Stores(this.st);
    this.stores.onIdentityChange = (pid) => this.emit('identity_changed', pid);
    this.authKey = createPrivateKey(this.st.authKeyPem);
  }

  // ---- HTTP -----------------------------------------------------------------------------
  request(method: string, path: string, body?: unknown, opts: { raw?: Buffer; noAuth?: boolean; binary?: boolean; token?: string; headers?: Record<string, string> } = {}): Promise<any> {
    return new Promise((resolve, reject) => {
      const u = new URL(path, this.baseUrl);
      const data = opts.raw ?? (body === undefined ? undefined : Buffer.from(JSON.stringify(body)));
      const headers: Record<string, string> = { ...(opts.headers ?? {}) };
      if (data) { headers['content-type'] = opts.raw ? 'application/octet-stream' : 'application/json'; headers['content-length'] = String(data.length); }
      const tok = opts.token ?? this.token;
      if (!opts.noAuth && tok) headers.authorization = `Bearer ${tok}`;
      const req = https.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method, headers, agent: this.agent }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const buf = Buffer.concat(chunks);
          if (opts.binary && res.statusCode === 200) return resolve(buf);
          let j: any = null;
          try { j = JSON.parse(buf.toString('utf8')); } catch { /* not json */ }
          if (res.statusCode && res.statusCode >= 200 && res.statusCode < 300) resolve(j);
          else reject(Object.assign(new Error(j?.error ?? `http_${res.statusCode}`), { status: res.statusCode, code: j?.error }));
        });
      });
      req.on('error', reject);
      req.setTimeout(20_000, () => req.destroy(new Error('timeout')));
      if (data) req.write(data);
      req.end();
    });
  }
  private async api(method: string, path: string, body?: unknown, o: any = {}): Promise<any> {
    await this.ensureToken();
    try {
      return await this.request(method, path, body, o);
    } catch (e: any) {
      if (e.status === 401 && e.code === 'session_expired') { this.token = null; await this.ensureToken(); return this.request(method, path, body, o); }
      throw e;
    }
  }

  // ---- Enrolment and login ----------------------------------------------------------------
  private genPreKeys(n: number) {
    const out: { id: number; pub: string }[] = [];
    for (let i = 0; i < n; i++) {
      const id = this.st.nextPreKeyId++;
      const priv = S.PrivateKey.generate();
      this.st.preKeys[id] = b64(S.PreKeyRecord.new(id, priv.getPublicKey(), priv).serialize());
      out.push({ id, pub: b64(priv.getPublicKey().serialize()) });
    }
    return out;
  }
  private genKyber(n: number, idOverride?: number) {
    const ik = S.IdentityKeyPair.deserialize(unb64(this.st.identity));
    const out: { id: number; pub: string; sig: string }[] = [];
    for (let i = 0; i < n; i++) {
      const id = idOverride ?? this.st.nextKyberId++;
      const kp = S.KEMKeyPair.generate();
      const sig = ik.privateKey.sign(kp.getPublicKey().serialize());
      this.st.kyberPreKeys[id] = b64(S.KyberPreKeyRecord.new(id, Date.now(), kp, sig).serialize());
      out.push({ id, pub: b64(kp.getPublicKey().serialize()), sig: b64(sig) });
    }
    return out;
  }

  static async enrol(opts: ClientOpts & { token: string; device?: Record<string, unknown> }): Promise<SentinelClient> {
    const c = new SentinelClient(opts);
    const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ik = S.IdentityKeyPair.generate();
    c.st = {
      baseUrl: opts.baseUrl, pid: '', deviceId: '', name: '', callsign: '', role: '',
      authKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }) as string,
      identity: b64(ik.serialize()), registrationId: 1 + (randomBytes(2).readUInt16BE(0) % 16380),
      sessions: {}, identities: {}, preKeys: {}, signedPreKeys: {}, kyberPreKeys: {}, senderKeys: {},
      nextPreKeyId: 1, nextKyberId: 1, groupSend: {}, verified: {},
    };
    c.init();
    const spkPriv = S.PrivateKey.generate();
    const spkSig = ik.privateKey.sign(spkPriv.getPublicKey().serialize());
    c.st.signedPreKeys[1] = b64(S.SignedPreKeyRecord.new(1, Date.now(), spkPriv.getPublicKey(), spkPriv, spkSig).serialize());
    const th = createHash('sha256').update(opts.token).digest('hex');
    const identityPub = b64(ik.publicKey.serialize());
    const r = await c.request('POST', '/v1/enrol', {
      token: opts.token,
      authPub: b64(publicKey.export({ type: 'spki', format: 'der' })),
      identityKey: identityPub,
      registrationId: c.st.registrationId,
      signedPreKey: { id: 1, pub: b64(spkPriv.getPublicKey().serialize()), sig: b64(spkSig) },
      lastResortKyber: c.genKyber(1, LAST_RESORT_KYBER_ID)[0],
      preKeys: c.genPreKeys(100),
      kyberPreKeys: c.genKyber(50),
      pop: b64(cryptoSign('sha256', Buffer.from(`sentinel-enrol-v1|${th}|${identityPub}`), privateKey)),
      device: opts.device ?? { model: 'Simulated handset', os: 'sim', platform: 'simulated' },
    }, { noAuth: true });
    Object.assign(c.st, { pid: r.pid, deviceId: r.deviceId, name: r.name, callsign: r.callsign, role: r.role });
    c.save();
    return c;
  }

  async login(): Promise<string> {
    const { nonce } = await this.request('POST', '/v1/auth/challenge', { deviceId: this.st.deviceId }, { noAuth: true });
    const sig = cryptoSign('sha256', Buffer.from(`sentinel-auth-v1|${this.st.deviceId}|${nonce}`), this.authKey);
    const r = await this.request('POST', '/v1/auth/verify', { deviceId: this.st.deviceId, nonce, sig: b64(sig) }, { noAuth: true });
    this.token = r.token;
    this.tokenExp = r.expiresAt;
    return r.token;
  }
  private async ensureToken(): Promise<void> {
    if (!this.token || this.tokenExp - Date.now() < 30_000) await this.login();
  }

  // ---- Stream ---------------------------------------------------------------------------------
  async connect(): Promise<void> {
    this.closed = false;
    await this.ensureToken();
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(this.baseUrl.replace(/^https/, 'wss') + '/v1/stream', { ca: this.caPem, minVersion: 'TLSv1.3' });
      this.ws = ws;
      let ready = false;
      ws.on('open', () => ws.send(JSON.stringify({ t: 'auth', token: this.token })));
      ws.on('message', (d) => {
        let m: any;
        try { m = JSON.parse(d.toString()); } catch { return; }
        if (m.t === 'ready') { ready = true; this.emit('ready'); resolve(); }
        else if (m.t === 'env') void this.lock(() => this.onEnvelope(m)).catch((e) => this.emit('error', e));
        else if (m.t === 'sent') { this.pendingSends.get(m.id)?.resolve(m); this.pendingSends.delete(m.id); }
        else if (m.t === 'send_error') { this.pendingSends.get(m.id)?.reject(Object.assign(new Error(m.error), { code: m.error })); this.pendingSends.delete(m.id); }
        else if (m.t === 'event') void this.onEvent(m);
      });
      ws.on('close', (code) => {
        this.ws = null;
        this.emit('disconnected', code);
        if (!ready) reject(new Error(`stream closed ${code}`));
        if (!this.closed && code !== 4003) setTimeout(() => { if (!this.closed) this.connect().catch(() => {}); }, 1500);
      });
      ws.on('error', (e) => { if (!ready) reject(e); });
    });
  }
  close(): void {
    this.closed = true;
    this.ws?.close();
    this.agent.destroy();
    this.save();
  }

  private async onEvent(m: any): Promise<void> {
    if (m.kind === 'group_changed') { this.groups.delete(m.id); }
    if (m.kind === 'identity_reset') {
      delete this.st.sessions[this.addr(m.pid).toString()];
      for (const g of Object.values(this.st.groupSend)) g.to = g.to.filter((p) => p !== m.pid);
    }
    if (m.kind === 'prekeys_low') await this.api('POST', '/v1/keys/replenish', { preKeys: this.genPreKeys(100), kyberPreKeys: this.genKyber(50) }).catch(() => {});
    this.emit('event', m);
    this.emit(`event:${m.kind}`, m);
  }

  // ---- Receiving ----------------------------------------------------------------------------------
  private async onEnvelope(env: any): Promise<void> {
    const from = this.addr(env.from);
    const body = unb64(env.body);
    let plain: Uint8Array;
    try {
      if (env.type === 3) {
        plain = await S.signalDecryptPreKey(S.PreKeySignalMessage.deserialize(body), from, this.self, this.stores.session, this.stores.identity, this.stores.prekey, this.stores.signed, this.stores.kyber);
      } else if (env.type === 2) {
        plain = await S.signalDecrypt(S.SignalMessage.deserialize(body), from, this.self, this.stores.session, this.stores.identity);
      } else if (env.type === 7) {
        plain = await S.groupDecrypt(from, this.stores.sender, body);
      } else {
        throw new Error('unknown envelope type');
      }
    } catch (e: any) {
      // Undecryptable or replayed ciphertext is dropped and acknowledged; it is never shown.
      this.ack(env.id);
      this.emit('decrypt_error', { from: env.from, group: env.group, id: env.id, error: String(e?.message ?? e) });
      if (env.type === 7 && env.group) void this.sendPayload(env.from, { k: 'skreq', g: env.group }).catch(() => {});
      return;
    }
    this.ack(env.id);
    let p: Payload;
    try { p = JSON.parse(unpad(plain).toString('utf8')); } catch { return; }
    if (!p || p.v !== 1 || typeof p.id !== 'string') return;
    // A group ciphertext must have been routed through the group it was written for.
    if (env.type === 7 && p.g !== env.group) { this.emit('decrypt_error', { from: env.from, id: env.id, error: 'group binding mismatch' }); return; }
    if (env.type !== 7 && env.group) return;
    this.save();
    if (p.k === 'skdm' && p.skdm && p.g) {
      await S.processSenderKeyDistributionMessage(from, S.SenderKeyDistributionMessage.deserialize(unb64(p.skdm)), this.stores.sender);
      return;
    }
    if (p.k === 'skreq' && p.g) {
      const gs = this.st.groupSend[p.g];
      if (gs) gs.to = gs.to.filter((x) => x !== env.from);
      return;
    }
    const inc: Incoming = { from: env.from, group: env.type === 7 ? env.group : (p.g ?? null), payload: p, serverTs: env.ts, envelopeId: env.id };
    if (p.k === 'receipt') { this.emit('receipt', inc); return; }
    if (p.k === 'text' || p.k === 'file' || p.k === 'location') {
      void this.sendPayload(env.from, { k: 'receipt', rcpt: { ids: [p.id], type: 'delivered' } }).catch(() => {});
    }
    this.emit('message', inc);
  }
  private ack(id: string): void {
    if (this.ws?.readyState === WebSocket.OPEN) this.ws.send(JSON.stringify({ t: 'ack', ids: [id] }));
  }

  // ---- Sending ------------------------------------------------------------------------------------
  private async ensureSession(pid: string): Promise<void> {
    if (this.st.sessions[this.addr(pid).toString()]) {
      const rec = await this.stores.session.getSession(this.addr(pid));
      if (rec?.hasCurrentState()) return;
    }
    const b = await this.api('GET', `/v1/keys/bundle/${pid}`);
    const bundle = S.PreKeyBundle.new(
      b.registrationId, 1, b.preKey?.id ?? null, b.preKey ? S.PublicKey.deserialize(unb64(b.preKey.pub)) : null,
      b.signedPreKey.id, S.PublicKey.deserialize(unb64(b.signedPreKey.pub)), unb64(b.signedPreKey.sig),
      S.PublicKey.deserialize(unb64(b.identityKey)), b.kyberPreKey.id, S.KEMPublicKey.deserialize(unb64(b.kyberPreKey.pub)), unb64(b.kyberPreKey.sig),
    );
    await S.processPreKeyBundle(bundle, this.addr(pid), this.self, this.stores.session, this.stores.identity);
  }

  private transmit(msg: { id: string; to?: string; group?: string; type: number; body: string }): Promise<any> {
    if (this.ws?.readyState === WebSocket.OPEN) {
      return new Promise((resolve, reject) => {
        this.pendingSends.set(msg.id, { resolve, reject });
        this.ws!.send(JSON.stringify({ t: 'send', ...msg }));
        setTimeout(() => { if (this.pendingSends.delete(msg.id)) reject(new Error('send timeout')); }, 15_000);
      });
    }
    return this.api('POST', '/v1/messages', msg);
  }

  private full(p: Partial<Payload>): Payload {
    return { v: 1, id: p.id ?? randomUUID(), ts: Date.now(), k: 'text', ...p } as Payload;
  }

  sendPayload(pid: string, partial: Partial<Payload>): Promise<Payload> {
    const p = this.full(partial);
    return this.lock(async () => {
      await this.ensureSession(pid);
      const ct = await S.signalEncrypt(pad(Buffer.from(JSON.stringify(p))), this.addr(pid), this.self, this.stores.session, this.stores.identity);
      this.save();
      await this.transmit({ id: p.k === 'text' || p.k === 'file' || p.k === 'location' ? p.id : randomUUID(), to: pid, type: ct.type(), body: b64(ct.serialize()) });
      return p;
    });
  }

  async groupInfo(gid: string, refresh = false): Promise<any> {
    if (refresh || !this.groups.has(gid)) {
      const { groups } = await this.api('GET', '/v1/groups');
      this.groups.clear();
      for (const g of groups) this.groups.set(g.id, g);
    }
    return this.groups.get(gid);
  }

  sendGroupPayload(gid: string, partial: Partial<Payload>): Promise<Payload> {
    const p = this.full({ ...partial, g: gid });
    return this.lock(async () => {
      const g = await this.groupInfo(gid, true);
      if (!g) throw new Error('not a member');
      let gs = this.st.groupSend[gid];
      // Membership changed: start a fresh sender key so removed members cannot read on.
      if (!gs || gs.epoch !== g.epoch) gs = this.st.groupSend[gid] = { epoch: g.epoch, dist: randomUUID(), to: [] };
      const others: string[] = g.members.map((m: any) => m.pid).filter((x: string) => x !== this.st.pid);
      const need = others.filter((x) => !gs.to.includes(x));
      if (need.length > 0) {
        const skdm = await S.SenderKeyDistributionMessage.create(this.self, gs.dist, this.stores.sender);
        for (const pid of need) {
          try {
            await this.ensureSession(pid);
            const inner = this.full({ k: 'skdm', g: gid, dist: gs.dist, epoch: gs.epoch, skdm: b64(skdm.serialize()) });
            const ct = await S.signalEncrypt(pad(Buffer.from(JSON.stringify(inner))), this.addr(pid), this.self, this.stores.session, this.stores.identity);
            await this.transmit({ id: randomUUID(), to: pid, type: ct.type(), body: b64(ct.serialize()) });
            gs.to.push(pid);
          } catch (e: any) {
            if (e.code !== 'recipient_has_no_device') throw e; // un-enrolled members simply miss out
          }
        }
      }
      const ct = await S.groupEncrypt(this.self, gs.dist, this.stores.sender, pad(Buffer.from(JSON.stringify(p))));
      this.save();
      await this.transmit({ id: p.id, group: gid, type: 7, body: b64(ct.serialize()) });
      return p;
    });
  }

  sendText(pid: string, body: string, o: { pri?: Priority; exp?: number } = {}) { return this.sendPayload(pid, { k: 'text', body, ...o }); }
  sendGroupText(gid: string, body: string, o: { pri?: Priority; exp?: number } = {}) { return this.sendGroupPayload(gid, { k: 'text', body, ...o }); }
  sendRead(pid: string, ids: string[]) { return this.sendPayload(pid, { k: 'receipt', rcpt: { ids, type: 'read' } }); }

  async uploadFile(data: Buffer, meta: { name: string; mime: string; kind: FileRef['kind']; dur?: number }): Promise<FileRef> {
    const { blob, key, sha256 } = encryptBlob(data);
    const r = await this.api('POST', '/v1/blobs', undefined, { raw: blob });
    return { blob: r.id, key: b64(key), sha256, size: data.length, ...meta };
  }
  async downloadFile(f: FileRef): Promise<Buffer> {
    const blob = await this.api('GET', `/v1/blobs/${f.blob}`, undefined, { binary: true });
    return decryptBlob(blob, unb64(f.key), f.sha256);
  }

  // Safety number shared by both parties (libsignal fingerprint, 5200 iterations, version 2).
  async safetyNumber(pid: string): Promise<string> {
    let theirs = this.st.identities[pid];
    if (!theirs) theirs = (await this.api('GET', `/v1/keys/identity/${pid}`)).identityKey;
    const mine = S.IdentityKeyPair.deserialize(unb64(this.st.identity)).publicKey;
    return S.Fingerprint.new(5200, 2, Buffer.from(this.st.pid), mine, Buffer.from(pid), S.PublicKey.deserialize(unb64(theirs!))).displayableFingerprint().toString();
  }
  identityFingerprint(): string {
    return createHash('sha256').update(S.IdentityKeyPair.deserialize(unb64(this.st.identity)).publicKey.serialize()).digest('hex');
  }

  // ---- Thin wrappers over the REST surface -------------------------------------------------------
  get = (path: string) => this.api('GET', path);
  post = (path: string, body: unknown = {}) => this.api('POST', path, body);
  put = (path: string, body: unknown = {}) => this.api('PUT', path, body);
}
