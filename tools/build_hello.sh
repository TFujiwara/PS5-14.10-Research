#!/bin/bash
SDK=$HOME/ps5-payload-sdk/ps5-payload-sdk
export PS5_PAYLOAD_SDK=$SDK
export PATH=$SDK/bin:$PATH
echo "=== building hello_argv test payload ==="
cd $SDK/samples/hello_argv
make clean 2>/dev/null
make 2>&1 | tail -10
if [ -f hello_argv.elf ]; then
  echo "=== hello_argv.elf built ==="
  ls -la hello_argv.elf
  cp hello_argv.elf /mnt/e/Proyectos/WIP/PS5-1410/PS5-14.10-Research/tools/hello_argv.elf
  echo "copied"
else
  echo "=== build failed ==="
fi
