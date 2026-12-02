#!/bin/bash
cd /mnt/d/Projects/mcp-writ
export CARGO_TARGET_DIR=/home/yuzame/mw-target
export RUSTFLAGS="-C linker=gcc"
export PATH=/home/yuzame/.cargo/bin:$PATH
cargo test --locked --lib namespaced > /home/yuzame/ns-test.log 2>&1
rc_test=$?
echo "nslib rc=$rc_test" >> /home/yuzame/ns-test.log
cargo build --locked --bin mcp-writ >> /home/yuzame/ns-test.log 2>&1
rc_build=$?
echo "binbuild rc=$rc_build" >> /home/yuzame/ns-test.log
[ $rc_test -ne 0 ] && exit $rc_test
exit $rc_build