#!/usr/bin/env bash
set -euo pipefail
# Official upstream commit also tracked by OpenEmbedded, including 2026 record fix.
ref=7bea48e5e850ab4cafbe68d3765cdaba13a86d6f
root="$(cd "$(dirname "$0")/.." && pwd)"
deps="$root/build-deps"
mkdir -p "$deps"
if [[ ! -d "$deps/bearssl/.git" ]]; then
  git init "$deps/bearssl"
  git -C "$deps/bearssl" remote add origin https://github.com/ckdur/bearssl.git
fi
git -C "$deps/bearssl" fetch --depth=1 origin "$ref"
git -C "$deps/bearssl" checkout --detach "$ref"
test "$(git -C "$deps/bearssl" rev-parse HEAD)" = "$ref"
python3 - "$root/src/github_https_roots.inc" "$deps/roots.pem" <<'PY'
import json, re, sys, ssl, hashlib
from pathlib import Path
src=Path(sys.argv[1]).read_text()
pem=''.join(json.loads(s) for s in re.findall(r'^\s*("[^"\n]*")',src,re.M))
certs=re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',pem,re.S)
expected={
 '96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6',
 '4ff460d54b9c86dabfbcfc5712e0400d2bed3fbc4d4fbdaa86e06adcd2a9ad7a',
}
assert len(certs)==2
assert {hashlib.sha256(ssl.PEM_cert_to_DER_cert(c)).hexdigest() for c in certs}==expected
Path(sys.argv[2]).write_text('\n'.join(certs)+'\n')
PY
make -C "$deps/bearssl" -j2 BUILD="$deps/host" CC=cc LD=cc "$deps/host/brssl"
"$deps/host/brssl" ta -q "$deps/roots.pem" > "$deps/github_trust.inc"
grep -Eq '^#define TAs_NUM +2$' "$deps/github_trust.inc"
cc -D_DEFAULT_SOURCE -Wall -Wextra -Werror -std=c11 -I"$deps/bearssl/inc" -I"$deps" \
  "$root/src/native_https_ps5.c" "$root/src/local_dns_fallback_ps5.c" "$root/src/dns_packet.c" \
  "$root/tests/test_https_response.c" "$deps/host/libbearssl.a" -o "$deps/https-tests"
"$deps/https-tests"
cc -D_DEFAULT_SOURCE -Wall -Wextra -Werror -std=c11 -I"$deps/bearssl/inc" -I"$deps" \
  "$root/tests/test_update_dns.c" "$deps/host/libbearssl.a" -o "$deps/update-dns-tests"
"$deps/update-dns-tests"
make -C "$deps/bearssl" -j2 BUILD="$deps/ps5" CC="$PS5_PAYLOAD_SDK/bin/prospero-clang" AR=ar "$deps/ps5/libbearssl.a"
