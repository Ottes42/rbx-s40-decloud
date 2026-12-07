#!/bin/bash
cd "$(dirname "$0")"
SYS=/usr/arm-linux-gnueabihf
exec qemu-arm -L $SYS \
  -E LD_PRELOAD="$PWD/libdir/liblog.so" \
  -E LD_LIBRARY_PATH="$PWD/libdir:$SYS/lib" \
  ./rbx_client_harness
