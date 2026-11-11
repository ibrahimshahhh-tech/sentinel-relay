// Turns a device's self-reported posture into findings. Self-reports come from the
// client, so a fully compromised device can lie; attestation (attestation.ts) is the
// only server-verified signal. Both facts are shown to operators.
import type { Policy } from './db.ts';

export interface Finding { code: string; severity: 'info' | 'low' | 'medium' | 'high' | 'critical'; text: string }
export interface Verdict { level: 'ok' | 'warn' | 'blocked'; findings: Finding[] }

export function evaluatePosture(p: any, pol: Policy): Verdict {
  const f: Finding[] = [];
  const add = (code: string, severity: Finding['severity'], text: string) => f.push({ code, severity, text });
  if (p?.rooted === true) add('rooted', 'high', 'Root or jailbreak indicators present');
  if (p?.signatureOk === false) add('tampered', 'critical', 'Application signature does not match the release certificate');
  if (p?.debuggerAttached === true) add('debugger', 'high', 'A debugger is attached to the application');
  if (p?.hooking === true) add('hooking', 'high', 'Instrumentation framework indicators present');
  if (p?.emulator === true) add('emulator', 'medium', 'Running on an emulator');
  if (p?.debuggable === true) add('debuggable', 'medium', 'Debuggable build of the application');
  if (p?.deviceSecure === false) add('no_screen_lock', pol.requireDeviceLock ? 'high' : 'medium', 'No screen lock is set on the device');
  if (p?.adbEnabled === true) add('adb', 'low', 'USB or wireless debugging is enabled');
  if (p?.devOptions === true) add('dev_options', 'info', 'Developer options are enabled');
  if (p?.hardwareBackedKeys === false) add('software_keys', 'medium', 'Keys are not protected by secure hardware');
  if (p?.strongBox === false && p?.hardwareBackedKeys !== false) add('no_strongbox', 'info', 'No StrongBox secure element; TEE is used instead');
  if (p?.biometricClass === 'none') add('no_biometrics', 'info', 'No strong biometric enrolled; PIN unlock is used');
  if (typeof p?.sdk === 'number' && p.sdk < pol.minAndroidSdk) add('os_unsupported', 'high', `OS API level ${p.sdk} is below the supported minimum`);
  if (typeof p?.patch === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(p.patch)) {
    const age = (Date.now() - Date.parse(p.patch)) / 86400_000;
    if (age > pol.minPatchAgeDays) add('patch_old', 'medium', `Security patch level is ${Math.round(age)} days old`);
  }
  if (p?.unknownInstaller === true) add('sideloaded', 'info', 'Installed outside a managed store');
  const worst = f.some((x) => x.severity === 'critical' || x.severity === 'high');
  const level = worst ? (pol.blockCompromisedDevices ? 'blocked' : 'warn') : f.some((x) => x.severity === 'medium' || x.severity === 'low') ? 'warn' : 'ok';
  return { level, findings: f };
}
