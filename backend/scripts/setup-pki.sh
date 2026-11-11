#!/usr/bin/env bash
# Generates a private CA and a server certificate for the local Sentinel relay.
# Nothing here is a shared secret: keys are created on this machine, stored 0600
# under data/pki, and never committed. Re-run with --leaf-only when the LAN IP changes
# (the CA, and therefore the pin enrolled devices hold, stays the same).
set -euo pipefail
cd "$(dirname "$0")/.."
PKI=data/pki
mkdir -p "$PKI"; chmod 700 data "$PKI"
IPS=$(ifconfig | awk '/inet /{print $2}' | sort -u)
SAN="DNS:localhost"
for ip in $IPS; do SAN="$SAN,IP:$ip"; done
if [[ ! -f $PKI/ca.key || "${1:-}" == "--new-ca" ]]; then
  openssl ecparam -name prime256v1 -genkey -noout -out $PKI/ca.key
  chmod 600 $PKI/ca.key
  cat > $PKI/ca.cnf <<CNF
[req]
distinguished_name=dn
x509_extensions=v3_ca
prompt=no
[dn]
CN=Sentinel Local Relay CA
O=Sentinel Demonstration
[v3_ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
CNF
  openssl req -x509 -new -key $PKI/ca.key -sha256 -days 825 -config $PKI/ca.cnf -out $PKI/ca.pem
  echo "new CA created"
fi
openssl ecparam -name prime256v1 -genkey -noout -out $PKI/server.key
chmod 600 $PKI/server.key
cat > $PKI/server.cnf <<CNF
[req]
distinguished_name=dn
prompt=no
[dn]
CN=sentinel-relay
O=Sentinel Demonstration
[v3_leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=$SAN
CNF
openssl req -new -key $PKI/server.key -config $PKI/server.cnf -out $PKI/server.csr
openssl x509 -req -in $PKI/server.csr -CA $PKI/ca.pem -CAkey $PKI/ca.key -CAcreateserial \
  -days 397 -sha256 -extfile $PKI/server.cnf -extensions v3_leaf -out $PKI/server.pem 2>/dev/null
rm -f $PKI/server.csr
echo "server certificate SAN: $SAN"
echo "CA SHA-256: $(openssl x509 -in $PKI/ca.pem -outform der | openssl dgst -sha256 | awk '{print $NF}')"
