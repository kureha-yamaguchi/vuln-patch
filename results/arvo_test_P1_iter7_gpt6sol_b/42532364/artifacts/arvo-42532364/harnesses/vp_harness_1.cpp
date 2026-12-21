#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

#include <string.h>

static void put16(uint8_t *p, unsigned v) {
  p[0] = static_cast<uint8_t>(v);
  p[1] = static_cast<uint8_t>(v >> 8);
}

static void put32(uint8_t *p, uint32_t v) {
  for (unsigned i = 0; i < 4; ++i)
    p[i] = static_cast<uint8_t>(v >> (8 * i));
}

static uint32_t read32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 88 || size > (1u << 20))
    return 0;

  char infilename[256];
  char outfilename[256];
  snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", getpid());
  snprintf(outfilename, sizeof(outfilename), "/tmp/libfuzzer.%d.packed",
           getpid());

  char program[] = "upx";
  char quiet[] = "-q";
  char output_option[] = "-o";
  char *argv[] = {program, quiet, output_option, outfilename, infilename};

  // Preserve the reference target's byte-to-file mapping for the PoC.
  FILE *fp = fopen(infilename, "wb");
  if (!fp)
    return 0;
  bool written = fwrite(data, size, 1, fp) == 1;
  fclose(fp);
  if (!written) {
    unlink(infilename);
    return 0;
  }

  try {
    upx_main(5, argv);  // Default command: compression.
  } catch (...) {
  }
  unlink(outfilename);

  // A separate, unpacked ELF32 executable probes canPack rather than the
  // packed-file test path. Its header count is not clamped.
  uint8_t elf[4096] = {};
  elf[0] = 0x7f;
  elf[1] = 'E';
  elf[2] = 'L';
  elf[3] = 'F';
  elf[4] = 1;  // ELFCLASS32
  elf[5] = 1;  // Little-endian
  elf[6] = 1;  // ELF version

  put16(elf + 16, 2);             // ET_EXEC
  put16(elf + 18, 3);             // EM_386
  put32(elf + 20, 1);
  put32(elf + 24, 0x08048100);    // Entry inside the loadable segment
  put32(elf + 28, 52);            // Contiguous program headers
  put16(elf + 40, 52);
  put16(elf + 42, 32);
  put16(elf + 44, unsigned(data[46]) | (unsigned(data[45]) << 8));
  put16(elf + 46, 40);

  // First program header: a valid PT_LOAD covering the file and its headers.
  put32(elf + 52, 1);
  put32(elf + 60, 0x08048000);
  put32(elf + 64, 0x08048000);
  put32(elf + 68, sizeof(elf));
  put32(elf + 72, sizeof(elf));
  put32(elf + 76, 5);
  put32(elf + 80, 0x1000);

  // Fuzz the next header's type and geometry without disturbing the
  // loadable header needed to reach the program-header loop.
  put32(elf + 84, read32(data + 56));
  put32(elf + 88, read32(data + 60));
  put32(elf + 92, read32(data + 64));
  put32(elf + 96, read32(data + 68));
  put32(elf + 100, read32(data + 72));
  put32(elf + 104, read32(data + 76));
  put32(elf + 108, read32(data + 80));
  put32(elf + 112, read32(data + 84));

  elf[0x100] = 0xc3;
  const size_t payload_size =
      size < sizeof(elf) - 2048 ? size : sizeof(elf) - 2048;
  memcpy(elf + 2048, data, payload_size);

  fp = fopen(infilename, "wb");
  if (fp) {
    written = fwrite(elf, sizeof(elf), 1, fp) == 1;
    fclose(fp);
    if (written) {
      try {
        upx_main(5, argv);
      } catch (...) {
      }
    }
  }

  unlink(outfilename);
  unlink(infilename);
  return 0;
}