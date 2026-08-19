#!/usr/bin/env bash
# Happy path, attacks, robustness. Asserts the exact exit code of every case.
# No `set -e` -- expected non-zero exits would kill the script.
set -u

FAILED=0
WORK=demo-work
OUT=$(mktemp)

hr() { printf '\n\033[1m--- %s ---\033[0m\n' "$1"; }

expect_exit() {
  want=$1; name=$2; shift 2
  "$@" >"$OUT" 2>&1
  got=$?
  if [ "$got" = "$want" ]; then
    echo "PASS  $name (exit $got)"
  else
    echo "FAIL  $name (want $want, got $got)"; FAILED=1
    sed 's/^/      /' "$OUT"
  fi
}

go build -o modelsig . || exit 1
rm -rf "$WORK" && mkdir -p "$WORK"
cp modelsig "$WORK"/ && cd "$WORK" || exit 1
BIN=./modelsig

cat > meta.json <<'META'
{
  "training_source": "imagenet-1k subset A, commit 9f2c1ab",
  "version": "v1.0.0"
}
META

head -c 1048576 /dev/urandom > model.onnx
head -c 1048576 /dev/urandom > model-v2.onnx
head -c 1048576 /dev/urandom > same-size.onnx
: > empty.onnx

hr "SETUP"
expect_exit 0 "keygen"      $BIN keygen -o publisher
expect_exit 0 "sign v1"     $BIN sign -k publisher.key -i model.onnx -m meta.json -o model.sig

cp manifest.json manifest.good.json
cp model.sig     model.good.sig
cp model.onnx    model.good.onnx

restore() {
  cp manifest.good.json manifest.json
  cp model.good.sig     model.sig
  cp model.good.onnx    model.onnx
}

hr "HAPPY PATH"
expect_exit 0 "load verified artifact" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

hr "ATTACKS"

# 1. flip one byte of the artifact. dd, not sed -- sed on binary is fragile.
restore
printf '\377' | dd of=model.onnx bs=1 seek=500000 conv=notrunc 2>/dev/null
expect_exit 4 "1 tampered weights" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

# 2. edit the manifest. sed -i.bak is portable across macOS and GNU.
restore
sed -i.bak 's/imagenet-1k subset A/totally-different-corpus/' manifest.json && rm -f manifest.json.bak
expect_exit 2 "2 tampered manifest" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

# 3. rollback: valid v1 manifest+sig, v2 artifact
restore
expect_exit 4 "3 rollback v1 manifest + v2 artifact" $BIN load -p publisher.pub -i model-v2.onnx -m manifest.json -s model.sig

# 4. algorithm confusion, edited inside the signed region
restore
sed -i.bak 's/"sig_alg": "ML-DSA-65"/"sig_alg": "Ed25519"/' manifest.json && rm -f manifest.json.bak
expect_exit 2 "4 algorithm confusion (unsigned edit)" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

# 4b. algorithm confusion signed by the REAL publisher key, verified against
# the REAL publisher.pub. Check 1 must pass so that check 2 is what refuses.
restore
sed -i.bak 's/"sig_alg": "ML-DSA-65"/"sig_alg": "Ed25519"/' manifest.json && rm -f manifest.json.bak
$BIN signraw -k publisher.key -m manifest.json -o confused.sig
expect_exit 3 "4b algorithm confusion (publisher-signed)" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s confused.sig

# 5. wrong key
restore
$BIN keygen -o other > /dev/null
$BIN sign -k other.key -i model.onnx -m meta.json -o other.sig -man other-manifest.json > /dev/null
expect_exit 2 "5 wrong key" $BIN load -p publisher.pub -i model.onnx -m other-manifest.json -s other.sig

hr "MISSING FILES (exit 5, named path)"
restore
expect_exit 5 "missing public key" $BIN load -p nope.pub -i model.onnx -m manifest.json -s model.sig
expect_exit 5 "missing artifact"   $BIN load -p publisher.pub -i nope.onnx -m manifest.json -s model.sig
expect_exit 5 "missing manifest"   $BIN load -p publisher.pub -i model.onnx -m nope.json -s model.sig
expect_exit 5 "missing signature"  $BIN load -p publisher.pub -i model.onnx -m manifest.json -s nope.sig

hr "ROBUSTNESS"

restore
head -c 1654 model.good.sig > model.sig
expect_exit 2 "sig truncated to half" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

restore
: > model.sig
expect_exit 2 "sig is 0 bytes" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

restore
head -c 3309 /dev/urandom > model.sig
expect_exit 2 "sig is random, correct length" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

restore
head -c 1942 publisher.pub > short.pub
expect_exit 2 "pubkey truncated by 10 bytes" $BIN load -p short.pub -i model.onnx -m manifest.json -s model.sig

restore
: > manifest.json
expect_exit 2 "manifest is 0 bytes" $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

restore
expect_exit 4 "artifact swapped, same size" $BIN load -p publisher.pub -i same-size.onnx -m manifest.json -s model.sig

$BIN sign -k publisher.key -i empty.onnx -m meta.json -o empty.sig -man empty-manifest.json > /dev/null
expect_exit 0 "empty artifact signs and verifies" $BIN load -p publisher.pub -i empty.onnx -m empty-manifest.json -s empty.sig

hr "GATE HELD: tampered artifact must not print the loaded line"
restore
printf '\377' | dd of=model.onnx bs=1 seek=500000 conv=notrunc 2>/dev/null
$BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig >"$OUT" 2>&1
if grep -q "first 16 bytes" "$OUT"; then
  echo "FAIL  gate leaked artifact bytes"; FAILED=1; sed 's/^/      /' "$OUT"
else
  echo "PASS  no artifact bytes printed on refusal"
fi
if grep -q "LOADED" "$OUT"; then
  echo "FAIL  printed LOADED on a refused artifact"; FAILED=1
else
  echo "PASS  no LOADED line on refusal"
fi

hr "RESULT"
rm -f "$OUT"
if [ "$FAILED" = "1" ]; then
  echo "SOME CASES FAILED"
  exit 1
fi
echo "ALL CASES PASSED"
