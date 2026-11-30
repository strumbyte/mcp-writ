#!/bin/bash
cd /mnt/d/Projects/mcp-writ
export CARGO_TARGET_DIR=/home/yuzame/mw-target
export RUSTFLAGS="-C linker=gcc"
export PATH=/home/yuzame/.cargo/bin:$PATH
cargo test --locked --lib warden::child > /home/yuzame/test-run.log 2>&1
rc=$?
echo "done rc=$rc" >> /home/yuzame/test-run.log
exit $rc