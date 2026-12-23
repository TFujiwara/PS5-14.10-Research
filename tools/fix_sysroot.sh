#!/bin/bash
sudo cp /opt/ps5-payload-sdk/lib/libsqlite3.a /opt/ps5-payload-sdk/target/lib/ 2>/dev/null
sudo mkdir -p /opt/ps5-payload-sdk/target/lib
sudo cp /opt/ps5-payload-sdk/lib/libsqlite3.a /opt/ps5-payload-sdk/target/lib/
ls -la /opt/ps5-payload-sdk/target/lib/libsqlite3.a && echo "libsqlite3.a in sysroot: OK"
echo "=== aarch64 tools ==="
sudo apt-get install -y binutils-aarch64-linux-gnu 2>&1 | tail -2
which aarch64-linux-gnu-ld && echo "aarch64 ld: OK"
which aarch64-linux-gnu-ld.bfd && echo "aarch64 ld.bfd: OK"
echo "=== now fix the Makefile ld for aarch64 ==="
cd $HOME/kstuff-ng
grep -n "fpkg_bootstrap_worker" Makefile | head -5
