# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# SPDX-License-Identifier: MPL-2.0
# Copyright (c) 2026 Jairus Tanaka <me@jairus.dev>

# Reproducible build script for go-ape's tiny native fast-loaders.
# Requires clang (macOS) and clang+lld (Linux/FreeBSD freestanding zero-libc).
# Outputs are stored gzip-compressed (.bin.gz) so embedding them adds only ~17-34 KiB
# to an APE file and is extracted once per host into ~/.cache/go-ape/.go-ape-ldr-1l.

.PHONY: all darwin linux freebsd windows lzma cape clean

FREESTANDING_CFLAGS = -Os -ffreestanding -nostdlib -static \
	-fno-stack-protector -fno-asynchronous-unwind-tables \
	-ffunction-sections -fdata-sections -Ifreestanding_inc -Wall -Wextra \
	-Wl,--gc-sections,--build-id=none,-s,-z,max-page-size=4096,--image-base=0x70000000

FREESTANDING_ARM64_CFLAGS = -Os -ffreestanding -nostdlib -static \
	-fno-stack-protector -fno-asynchronous-unwind-tables \
	-ffunction-sections -fdata-sections -Ifreestanding_inc -Wall -Wextra \
	-Wl,--gc-sections,--build-id=none,-s,-z,max-page-size=65536,--image-base=0x70000000

all: darwin linux freebsd windows lzma cape

darwin: ../ape/loaders/darwin_universal.bin.gz

../ape/loaders/darwin_universal.bin.gz: loader_darwin.c goape_hdr.h third_party/zstddeclib.c
	@mkdir -p ../ape/loaders
	clang -arch arm64 -Os -mmacosx-version-min=11.0 -Wall -Wextra -Wl,-dead_strip -o ../ape/loaders/.darwin_arm64.bin loader_darwin.c
	strip -x ../ape/loaders/.darwin_arm64.bin
	codesign -s - --force ../ape/loaders/.darwin_arm64.bin
	clang -arch x86_64 -Os -mmacosx-version-min=11.0 -Wall -Wextra -Wl,-dead_strip -o ../ape/loaders/.darwin_amd64.bin loader_darwin.c
	strip -x ../ape/loaders/.darwin_amd64.bin
	codesign -s - --force ../ape/loaders/.darwin_amd64.bin
	lipo -create ../ape/loaders/.darwin_arm64.bin ../ape/loaders/.darwin_amd64.bin -output ../ape/loaders/.darwin_universal.bin
	gzip -9 -n -c ../ape/loaders/.darwin_universal.bin > $@
	rm -f ../ape/loaders/.darwin_arm64.bin ../ape/loaders/.darwin_amd64.bin ../ape/loaders/.darwin_universal.bin

linux: ../ape/loaders/linux_amd64.bin.gz ../ape/loaders/linux_arm64.bin.gz

../ape/loaders/linux_amd64.bin.gz: loader_linux.c goape_hdr.h third_party/zstddeclib.c
	@mkdir -p ../ape/loaders
	clang --target=x86_64-linux-gnu -fuse-ld=lld $(FREESTANDING_CFLAGS) -o ../ape/loaders/.linux_amd64.bin loader_linux.c
	gzip -9 -n -c ../ape/loaders/.linux_amd64.bin > $@
	rm -f ../ape/loaders/.linux_amd64.bin

../ape/loaders/linux_arm64.bin.gz: loader_linux.c goape_hdr.h third_party/zstddeclib.c
	@mkdir -p ../ape/loaders
	clang --target=aarch64-linux-gnu -fuse-ld=lld $(FREESTANDING_ARM64_CFLAGS) -o ../ape/loaders/.linux_arm64.bin loader_linux.c
	gzip -9 -n -c ../ape/loaders/.linux_arm64.bin > $@
	rm -f ../ape/loaders/.linux_arm64.bin

freebsd: ../ape/loaders/freebsd_amd64.bin.gz ../ape/loaders/freebsd_arm64.bin.gz

../ape/loaders/freebsd_amd64.bin.gz: loader_freebsd.c goape_hdr.h third_party/zstddeclib.c
	@mkdir -p ../ape/loaders
	clang --target=x86_64-unknown-freebsd13 -fuse-ld=lld $(FREESTANDING_CFLAGS) -o ../ape/loaders/.freebsd_amd64.bin loader_freebsd.c
	gzip -9 -n -c ../ape/loaders/.freebsd_amd64.bin > $@
	rm -f ../ape/loaders/.freebsd_amd64.bin

../ape/loaders/freebsd_arm64.bin.gz: loader_freebsd.c goape_hdr.h third_party/zstddeclib.c
	@mkdir -p ../ape/loaders
	clang --target=aarch64-unknown-freebsd13 -fuse-ld=lld $(FREESTANDING_CFLAGS) -o ../ape/loaders/.freebsd_arm64.bin loader_freebsd.c
	gzip -9 -n -c ../ape/loaders/.freebsd_arm64.bin > $@
	rm -f ../ape/loaders/.freebsd_arm64.bin

windows: ../ape/loaders/windows_amd64.bin.gz ../ape/loaders/windows_arm64.bin.gz

../ape/loaders/windows_amd64.bin.gz: loader_windows.c goape_hdr.h third_party/zstddeclib.c
	@mkdir -p ../ape/loaders
	clang --target=x86_64-pc-windows-msvc -Oz -ffreestanding -fno-stack-protector \
		-mno-stack-arg-probe -Ifreestanding_inc -Wall -Wextra \
		-c -o ../ape/loaders/.windows_amd64.obj loader_windows.c
	lld-link /entry:goape_win_entry /subsystem:console /nodefaultlib \
		/base:0x170000000 /fixed:no /dynamicbase /nxcompat \
		/merge:.rdata=.text /filealign:512 /opt:ref /opt:icf \
		/out:../ape/loaders/.windows_amd64.bin ../ape/loaders/.windows_amd64.obj
	gzip -9 -n -c ../ape/loaders/.windows_amd64.bin > $@
	rm -f ../ape/loaders/.windows_amd64.obj ../ape/loaders/.windows_amd64.bin

../ape/loaders/windows_arm64.bin.gz: loader_windows.c goape_hdr.h third_party/zstddeclib.c
	@mkdir -p ../ape/loaders
	clang --target=aarch64-pc-windows-msvc -Oz -ffreestanding -fno-stack-protector \
		-mno-stack-arg-probe -Ifreestanding_inc -Wall -Wextra \
		-c -o ../ape/loaders/.windows_arm64.obj loader_windows.c
	lld-link /entry:goape_win_entry /subsystem:console /nodefaultlib \
		/base:0x170000000 /fixed:no /dynamicbase /nxcompat \
		/merge:.rdata=.text /filealign:512 /opt:ref /opt:icf \
		/out:../ape/loaders/.windows_arm64.bin ../ape/loaders/.windows_arm64.obj
	gzip -9 -n -c ../ape/loaders/.windows_arm64.bin > $@
	rm -f ../ape/loaders/.windows_arm64.obj ../ape/loaders/.windows_arm64.bin

lzma: ../ape/loaders/darwin_universal_lzma.bin.gz \
      ../ape/loaders/linux_amd64_lzma.bin.gz \
      ../ape/loaders/linux_arm64_lzma.bin.gz \
      ../ape/loaders/freebsd_amd64_lzma.bin.gz \
      ../ape/loaders/freebsd_arm64_lzma.bin.gz \
      ../ape/loaders/windows_amd64_lzma.bin.gz \
      ../ape/loaders/windows_arm64_lzma.bin.gz

LZMA_FREESTANDING_CFLAGS = -O2 -ffreestanding -nostdlib -static \
	-fno-stack-protector -fno-asynchronous-unwind-tables \
	-ffunction-sections -fdata-sections -Ifreestanding_inc -Wall -Wextra \
	-Wl,--gc-sections,--build-id=none,-s,-z,max-page-size=4096,--image-base=0x70000000

LZMA_FREESTANDING_ARM64_CFLAGS = -O2 -ffreestanding -nostdlib -static \
	-fno-stack-protector -fno-asynchronous-unwind-tables \
	-ffunction-sections -fdata-sections -Ifreestanding_inc -Wall -Wextra \
	-Wl,--gc-sections,--build-id=none,-s,-z,max-page-size=65536,--image-base=0x70000000

LZMA_DARWIN_CFLAGS = -O2 -DGOAPE_USE_LZMA -mmacosx-version-min=11.0 \
	-fno-asynchronous-unwind-tables -fno-unwind-tables -fno-stack-protector -fomit-frame-pointer \
	-Wall -Wextra -Wl,-dead_strip,-S,-x

../ape/loaders/darwin_universal_lzma.bin.gz: loader_darwin.c goape_hdr.h third_party/lzmadec.h
	@mkdir -p ../ape/loaders
	clang -arch arm64 $(LZMA_DARWIN_CFLAGS) -o ../ape/loaders/.darwin_arm64_lzma.bin loader_darwin.c
	strip -x ../ape/loaders/.darwin_arm64_lzma.bin
	codesign -s - --force ../ape/loaders/.darwin_arm64_lzma.bin
	clang -arch x86_64 $(LZMA_DARWIN_CFLAGS) -o ../ape/loaders/.darwin_amd64_lzma.bin loader_darwin.c
	strip -x ../ape/loaders/.darwin_amd64_lzma.bin
	codesign -s - --force ../ape/loaders/.darwin_amd64_lzma.bin
	lipo -create ../ape/loaders/.darwin_arm64_lzma.bin ../ape/loaders/.darwin_amd64_lzma.bin -output ../ape/loaders/.darwin_universal_lzma.bin
	gzip -9 -n -c ../ape/loaders/.darwin_universal_lzma.bin > $@
	rm -f ../ape/loaders/.darwin_arm64_lzma.bin ../ape/loaders/.darwin_amd64_lzma.bin ../ape/loaders/.darwin_universal_lzma.bin

../ape/loaders/linux_amd64_lzma.bin.gz: loader_linux.c goape_hdr.h third_party/lzmadec.h
	@mkdir -p ../ape/loaders
	clang --target=x86_64-linux-gnu -fuse-ld=lld -DGOAPE_USE_LZMA $(LZMA_FREESTANDING_CFLAGS) -o ../ape/loaders/.linux_amd64_lzma.bin loader_linux.c
	gzip -9 -n -c ../ape/loaders/.linux_amd64_lzma.bin > $@
	rm -f ../ape/loaders/.linux_amd64_lzma.bin

../ape/loaders/linux_arm64_lzma.bin.gz: loader_linux.c goape_hdr.h third_party/lzmadec.h
	@mkdir -p ../ape/loaders
	clang --target=aarch64-linux-gnu -fuse-ld=lld -DGOAPE_USE_LZMA $(LZMA_FREESTANDING_ARM64_CFLAGS) -o ../ape/loaders/.linux_arm64_lzma.bin loader_linux.c
	gzip -9 -n -c ../ape/loaders/.linux_arm64_lzma.bin > $@
	rm -f ../ape/loaders/.linux_arm64_lzma.bin

../ape/loaders/freebsd_amd64_lzma.bin.gz: loader_freebsd.c goape_hdr.h third_party/lzmadec.h
	@mkdir -p ../ape/loaders
	clang --target=x86_64-unknown-freebsd13 -fuse-ld=lld -DGOAPE_USE_LZMA $(LZMA_FREESTANDING_CFLAGS) -o ../ape/loaders/.freebsd_amd64_lzma.bin loader_freebsd.c
	gzip -9 -n -c ../ape/loaders/.freebsd_amd64_lzma.bin > $@
	rm -f ../ape/loaders/.freebsd_amd64_lzma.bin

../ape/loaders/freebsd_arm64_lzma.bin.gz: loader_freebsd.c goape_hdr.h third_party/lzmadec.h
	@mkdir -p ../ape/loaders
	clang --target=aarch64-unknown-freebsd13 -fuse-ld=lld -DGOAPE_USE_LZMA $(LZMA_FREESTANDING_CFLAGS) -o ../ape/loaders/.freebsd_arm64_lzma.bin loader_freebsd.c
	gzip -9 -n -c ../ape/loaders/.freebsd_arm64_lzma.bin > $@
	rm -f ../ape/loaders/.freebsd_arm64_lzma.bin

../ape/loaders/windows_amd64_lzma.bin.gz: loader_windows.c goape_hdr.h third_party/lzmadec.h
	@mkdir -p ../ape/loaders
	clang --target=x86_64-pc-windows-msvc -O2 -DGOAPE_USE_LZMA -ffreestanding -fno-stack-protector \
		-mno-stack-arg-probe -Ifreestanding_inc -Wall -Wextra \
		-c -o ../ape/loaders/.windows_amd64_lzma.obj loader_windows.c
	lld-link /entry:goape_win_entry /subsystem:console /nodefaultlib \
		/base:0x170000000 /fixed:no /dynamicbase /nxcompat \
		/merge:.rdata=.text /filealign:512 /opt:ref /opt:icf \
		/out:../ape/loaders/.windows_amd64_lzma.bin ../ape/loaders/.windows_amd64_lzma.obj
	gzip -9 -n -c ../ape/loaders/.windows_amd64_lzma.bin > $@
	rm -f ../ape/loaders/.windows_amd64_lzma.obj ../ape/loaders/.windows_amd64_lzma.bin

../ape/loaders/windows_arm64_lzma.bin.gz: loader_windows.c goape_hdr.h third_party/lzmadec.h
	@mkdir -p ../ape/loaders
	clang --target=aarch64-pc-windows-msvc -O2 -DGOAPE_USE_LZMA -ffreestanding -fno-stack-protector \
		-mno-stack-arg-probe -Ifreestanding_inc -Wall -Wextra \
		-c -o ../ape/loaders/.windows_arm64_lzma.obj loader_windows.c
	lld-link /entry:goape_win_entry /subsystem:console /nodefaultlib \
		/base:0x170000000 /fixed:no /dynamicbase /nxcompat \
		/merge:.rdata=.text /filealign:512 /opt:ref /opt:icf \
		/out:../ape/loaders/.windows_arm64_lzma.bin ../ape/loaders/.windows_arm64_lzma.obj
	gzip -9 -n -c ../ape/loaders/.windows_arm64_lzma.bin > $@
	rm -f ../ape/loaders/.windows_arm64_lzma.obj ../ape/loaders/.windows_arm64_lzma.bin

cape: ../ape/loaders/darwin_universal_cape.bin.gz \
      ../ape/loaders/linux_amd64_cape.bin.gz \
      ../ape/loaders/linux_arm64_cape.bin.gz \
      ../ape/loaders/freebsd_amd64_cape.bin.gz \
      ../ape/loaders/freebsd_arm64_cape.bin.gz \
      ../ape/loaders/windows_amd64_cape.bin.gz \
      ../ape/loaders/windows_arm64_cape.bin.gz

CAPE_DARWIN_ARM64_CFLAGS = -O2 -DGOAPE_USE_CAPE -mmacosx-version-min=11.0 \
	-fno-asynchronous-unwind-tables -fno-unwind-tables -fno-stack-protector -fomit-frame-pointer \
	-Wall -Wextra -Wl,-dead_strip,-S,-x

CAPE_DARWIN_AMD64_CFLAGS = -O2 -DGOAPE_USE_CAPE -mmacosx-version-min=11.0 \
	-fno-asynchronous-unwind-tables -fno-unwind-tables -fno-stack-protector -fomit-frame-pointer \
	-Wall -Wextra -Wl,-dead_strip,-S,-x

../ape/loaders/darwin_universal_cape.bin.gz: loader_darwin.c goape_hdr.h third_party/capedec.h
	@mkdir -p ../ape/loaders
	clang -arch arm64 $(CAPE_DARWIN_ARM64_CFLAGS) -o ../ape/loaders/.darwin_arm64_cape.bin loader_darwin.c
	strip -x ../ape/loaders/.darwin_arm64_cape.bin
	codesign -s - --force ../ape/loaders/.darwin_arm64_cape.bin
	clang -arch x86_64 $(CAPE_DARWIN_AMD64_CFLAGS) -o ../ape/loaders/.darwin_amd64_cape.bin loader_darwin.c
	strip -x ../ape/loaders/.darwin_amd64_cape.bin
	codesign -s - --force ../ape/loaders/.darwin_amd64_cape.bin
	lipo -create ../ape/loaders/.darwin_arm64_cape.bin ../ape/loaders/.darwin_amd64_cape.bin -output ../ape/loaders/.darwin_universal_cape.bin
	gzip -9 -n -c ../ape/loaders/.darwin_universal_cape.bin > $@
	rm -f ../ape/loaders/.darwin_arm64_cape.bin ../ape/loaders/.darwin_amd64_cape.bin ../ape/loaders/.darwin_universal_cape.bin

../ape/loaders/linux_amd64_cape.bin.gz: loader_linux.c goape_hdr.h third_party/capedec.h
	@mkdir -p ../ape/loaders
	clang --target=x86_64-linux-gnu -fuse-ld=lld -DGOAPE_USE_CAPE $(LZMA_FREESTANDING_CFLAGS) -O2 -o ../ape/loaders/.linux_amd64_cape.bin loader_linux.c
	gzip -9 -n -c ../ape/loaders/.linux_amd64_cape.bin > $@
	rm -f ../ape/loaders/.linux_amd64_cape.bin

../ape/loaders/linux_arm64_cape.bin.gz: loader_linux.c goape_hdr.h third_party/capedec.h
	@mkdir -p ../ape/loaders
	clang --target=aarch64-linux-gnu -fuse-ld=lld -DGOAPE_USE_CAPE $(LZMA_FREESTANDING_ARM64_CFLAGS) -O2 -o ../ape/loaders/.linux_arm64_cape.bin loader_linux.c
	gzip -9 -n -c ../ape/loaders/.linux_arm64_cape.bin > $@
	rm -f ../ape/loaders/.linux_arm64_cape.bin

../ape/loaders/freebsd_amd64_cape.bin.gz: loader_freebsd.c goape_hdr.h third_party/capedec.h
	@mkdir -p ../ape/loaders
	clang --target=x86_64-unknown-freebsd13 -fuse-ld=lld -DGOAPE_USE_CAPE $(FREESTANDING_CFLAGS) -O2 -o ../ape/loaders/.freebsd_amd64_cape.bin loader_freebsd.c
	gzip -9 -n -c ../ape/loaders/.freebsd_amd64_cape.bin > $@
	rm -f ../ape/loaders/.freebsd_amd64_cape.bin

../ape/loaders/freebsd_arm64_cape.bin.gz: loader_freebsd.c goape_hdr.h third_party/capedec.h
	@mkdir -p ../ape/loaders
	clang --target=aarch64-unknown-freebsd13 -fuse-ld=lld -DGOAPE_USE_CAPE $(FREESTANDING_CFLAGS) -O2 -o ../ape/loaders/.freebsd_arm64_cape.bin loader_freebsd.c
	gzip -9 -n -c ../ape/loaders/.freebsd_arm64_cape.bin > $@
	rm -f ../ape/loaders/.freebsd_arm64_cape.bin

../ape/loaders/windows_amd64_cape.bin.gz: loader_windows.c goape_hdr.h third_party/capedec.h
	@mkdir -p ../ape/loaders
	clang --target=x86_64-pc-windows-msvc -O2 -DGOAPE_USE_CAPE -ffreestanding -fno-stack-protector \
		-mno-stack-arg-probe -Ifreestanding_inc -Wall -Wextra \
		-c -o ../ape/loaders/.windows_amd64_cape.obj loader_windows.c
	lld-link /entry:goape_win_entry /subsystem:console /nodefaultlib \
		/base:0x170000000 /fixed:no /dynamicbase /nxcompat \
		/merge:.rdata=.text /filealign:512 /opt:ref /opt:icf \
		/out:../ape/loaders/.windows_amd64_cape.bin ../ape/loaders/.windows_amd64_cape.obj
	gzip -9 -n -c ../ape/loaders/.windows_amd64_cape.bin > $@
	rm -f ../ape/loaders/.windows_amd64_cape.obj ../ape/loaders/.windows_amd64_cape.bin

../ape/loaders/windows_arm64_cape.bin.gz: loader_windows.c goape_hdr.h third_party/capedec.h
	@mkdir -p ../ape/loaders
	clang --target=aarch64-pc-windows-msvc -O2 -DGOAPE_USE_CAPE -ffreestanding -fno-stack-protector \
		-mno-stack-arg-probe -Ifreestanding_inc -Wall -Wextra \
		-c -o ../ape/loaders/.windows_arm64_cape.obj loader_windows.c
	lld-link /entry:goape_win_entry /subsystem:console /nodefaultlib \
		/base:0x170000000 /fixed:no /dynamicbase /nxcompat \
		/merge:.rdata=.text /filealign:512 /opt:ref /opt:icf \
		/out:../ape/loaders/.windows_arm64_cape.bin ../ape/loaders/.windows_arm64_cape.obj
	gzip -9 -n -c ../ape/loaders/.windows_arm64_cape.bin > $@
	rm -f ../ape/loaders/.windows_arm64_cape.obj ../ape/loaders/.windows_arm64_cape.bin

clean:
	rm -f ../ape/loaders/*.bin ../ape/loaders/*.bin.gz
