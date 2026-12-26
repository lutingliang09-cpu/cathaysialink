#!/usr/bin/env bash
set -euo pipefail

mkdir -p "$HOME/.cargo"
cat > "$HOME/.cargo/config.toml" <<'EOF'
[source.crates-io]
replace-with = "rsproxy-sparse"
[source.rsproxy-sparse]
registry = "sparse+https://rsproxy.cn/index/"
EOF

export PATH="$HOME/.cargo/bin:$PATH"

mkdir -p /tmp/loca-linux-build
cp /mnt/e/locaproxy/Cargo.toml /tmp/loca-linux-build/
rm -rf /tmp/loca-linux-build/crates
cp -r /mnt/e/locaproxy/crates /tmp/loca-linux-build/

python3 - /tmp/loca-linux-build/Cargo.toml <<'PY'
import sys
p = sys.argv[1]
txt = open(p).read()
txt = txt.replace(
    'tokio-rustls = "0.26"',
    'tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "logging", "tls12"] }'
)
open(p, "w").write(txt)
PY

cd /tmp/loca-linux-build
mkdir -p /mnt/e/locaproxy/deploy/dist

if CC_x86_64_unknown_linux_musl=gcc cargo build --release -p loca-server --target x86_64-unknown-linux-musl; then
  cp target/x86_64-unknown-linux-musl/release/loca-server /mnt/e/locaproxy/deploy/dist/loca-server-linux-x86_64-musl
  cp target/x86_64-unknown-linux-musl/release/loca-server /mnt/e/locaproxy/deploy/dist/loca-server
  echo "BUILT_STATIC_MUSL_OK"
else
  echo "MUSL_NEEDS_MUSL_TOOLS_FALLBACK_TO_GNU"
  cargo build --release -p loca-server
  cp target/release/loca-server /mnt/e/locaproxy/deploy/dist/loca-server-linux-x86_64
  cp target/release/loca-server /mnt/e/locaproxy/deploy/dist/loca-server
  echo "BUILT_LINUX_GNU_OK"
fi

ls -lh /mnt/e/locaproxy/deploy/dist/loca-server
ldd /mnt/e/locaproxy/deploy/dist/loca-server 2>&1 || true
