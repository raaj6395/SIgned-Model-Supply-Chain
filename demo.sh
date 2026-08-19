#!/usr/bin/env bash
# Happy path, then five attacks. Every attack must exit non-zero.
set -u

WORK=demo-work

hr() { printf '\n\033[1m=== %s ===\033[0m\n' "$1"; }

run() {
  "$@"
  printf '\033[1mexit code: %d\033[0m\n' "$?"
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

hr "SETUP: keygen"
run $BIN keygen -o publisher

hr "SETUP: sign v1"
run $BIN sign -k publisher.key -i model.onnx -m meta.json -o model.sig

cp manifest.json manifest.good.json
cp model.sig model.good.sig
cp model.onnx model.good.onnx

restore() {
  cp manifest.good.json manifest.json
  cp model.good.sig model.sig
  cp model.good.onnx model.onnx
}

hr "HAPPY PATH: load must succeed, exit 0"
run $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

hr "ATTACK 1: tampered weights, one byte flipped -> check 3, exit 4"
restore
# flip byte 500000 without rewriting the file
printf '\xff' | dd of=model.onnx bs=1 seek=500000 conv=notrunc status=none
run $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

hr "ATTACK 2: tampered manifest, training_source edited -> check 1, exit 2"
restore
sed -i '' 's/imagenet-1k subset A/totally-different-corpus/' manifest.json
run $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

hr "ATTACK 3: rollback, valid v1 manifest+sig with v2 artifact -> check 3, exit 4"
restore
run $BIN load -p publisher.pub -i model-v2.onnx -m manifest.json -s model.sig

hr "ATTACK 4: algorithm confusion, sig_alg edited to Ed25519 -> check 1, exit 2"
restore
sed -i '' 's/"sig_alg": "ML-DSA-65"/"sig_alg": "Ed25519"/' manifest.json
run $BIN load -p publisher.pub -i model.onnx -m manifest.json -s model.sig

hr "ATTACK 4b: algorithm confusion the hard way -- attacker signs the edited"
hr "           manifest with their OWN key, so check 1 passes -> check 2, exit 3"
restore
$BIN keygen -o attacker > /dev/null
$BIN sign -k attacker.key -i model.onnx -m meta.json -o unused.sig -man confused.json > /dev/null
sed -i '' 's/"sig_alg": "ML-DSA-65"/"sig_alg": "Ed25519"/' confused.json
$BIN signraw -k attacker.key -m confused.json -o confused.sig
run $BIN load -p attacker.pub -i model.onnx -m confused.json -s confused.sig

hr "ATTACK 5: wrong key, signed with key B verified with key A -> check 1, exit 2"
restore
$BIN keygen -o other > /dev/null
$BIN sign -k other.key -i model.onnx -m meta.json -o other.sig -man other-manifest.json > /dev/null
run $BIN load -p publisher.pub -i model.onnx -m other-manifest.json -s other.sig

hr "DONE"
