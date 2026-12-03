#!/bin/sh
# Runs once at image build time. Keys and certificates are generated here and
# never committed. Every service of the tls family uses this one image; the
# compose file picks the nginx configuration (and OpenSSL policy) per service.
set -eu

OUT=/etc/nginx/tls
WORK=/tmp/tls-build
mkdir -p "$OUT" "$WORK/new"
: > "$WORK/index.txt"
echo 1000 > "$WORK/serial"
CNF=/build/openssl-ca.cnf
cd "$OUT"

# Weak (172.28.0.40): RSA 1024, self-signed with SHA-1, expired in 2021,
# names wrong-name.invalid only.
openssl genrsa -out weak.key 1024
openssl req -new -key weak.key -subj "/CN=wrong-name.invalid" -out "$WORK/weak.csr"
openssl ca -batch -notext -config "$CNF" -selfsign -keyfile weak.key \
    -in "$WORK/weak.csr" -out weak.crt -md sha1 \
    -startdate 20200101000000Z -enddate 20210101000000Z -extensions weak_ext

# Lab CA, valid for 20 years from the build.
openssl req -x509 -newkey rsa:3072 -sha256 -days 7300 -nodes \
    -subj "/CN=Sussus Lab TLS CA" -keyout "$WORK/ca.key" -out ca.crt \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign"

# Hardened twin (172.28.0.41): RSA 2048, SHA-256, issued by the lab CA, valid
# for 20 years (so recorded transcripts stay valid), SAN matching lab names.
openssl req -new -newkey rsa:2048 -nodes -keyout good.key \
    -subj "/CN=www.lab.test" -out "$WORK/good.csr"
cat > "$WORK/good.ext" <<'EOF'
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
subjectAltName = DNS:www.lab.test, DNS:tls-good.lab.test
EOF
openssl x509 -req -in "$WORK/good.csr" -CA ca.crt -CAkey "$WORK/ca.key" \
    -set_serial 0x2001 -days 7300 -sha256 -extfile "$WORK/good.ext" -out good-leaf.crt
cat good-leaf.crt ca.crt > good.crt

# Not yet valid (172.28.0.42): RSA 2048 but signed by the lab CA with MD5,
# valid only from 2040.
openssl req -new -newkey rsa:2048 -nodes -keyout notyet.key \
    -subj "/CN=notyet.lab.test" -out "$WORK/notyet.csr"
openssl ca -batch -notext -config "$CNF" -cert ca.crt -keyfile "$WORK/ca.key" \
    -in "$WORK/notyet.csr" -out notyet-leaf.crt -md md5 \
    -startdate 20400101000000Z -enddate 20410101000000Z -extensions notyet_ext
cat notyet-leaf.crt ca.crt > notyet.crt

# The CA key is not needed at run time.
rm -rf "$WORK"
chmod 600 ./*.key
