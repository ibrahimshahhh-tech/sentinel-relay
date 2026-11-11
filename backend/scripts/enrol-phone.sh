#!/usr/bin/env bash
# Waits for the connected phone to be unlocked, then issues a fresh single-use enrolment
# code for the first real (non-simulated) person and opens it in the app.
set -euo pipefail
cd "$(dirname "$0")/.."
A=http://127.0.0.1:${SENTINEL_ADMIN_PORT:-8470}
S=$(adb devices | awk 'NR>1 && $2=="device"{print $1; exit}')
[ -n "$S" ] || { echo "no phone connected over adb"; exit 1; }
adb -s "$S" shell input keyevent KEYCODE_WAKEUP </dev/null
for i in $(seq 1 170); do
  if adb -s "$S" shell dumpsys window </dev/null | grep -q "isKeyguardShowing=false"; then break; fi
  [ "$i" = 170 ] && { echo "phone still locked after waiting"; exit 2; }
  sleep 3
done
PW=$(sed -n 's/^password: //p' data/admin-credentials.txt)
JAR=$(mktemp)
CSRF=$(curl -s -c "$JAR" -X POST $A/admin/api/login -H 'content-type: application/json' -d "{\"username\":\"commander\",\"password\":\"$PW\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["csrf"])')
OP=$(curl -s -b "$JAR" $A/admin/api/personnel | python3 -c 'import sys,json;print([p["pid"] for p in json.load(sys.stdin)["personnel"] if not p["simulated"]][0])')
URI=$(curl -s -b "$JAR" -X POST $A/admin/api/personnel/$OP/enrol-token -H 'content-type: application/json' -H "x-csrf: $CSRF" -d '{}' | python3 -c 'import sys,json;print(json.load(sys.stdin)["uri"])')
rm -f "$JAR"
adb -s "$S" shell "am start -a android.intent.action.VIEW -d '$URI' ${1:-org.sentinel.app.debug}" </dev/null >/dev/null
echo "enrolment link opened for $OP"
