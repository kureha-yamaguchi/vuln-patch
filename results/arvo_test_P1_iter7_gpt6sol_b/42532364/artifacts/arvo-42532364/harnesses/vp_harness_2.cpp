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

static void put64(uint8_t *p, uint64_t v) {
  put32(p, static_cast<uint32_t>(v));
  put32(p + 4, static_cast<uint32_t>(v >> 32));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 56 || size > (1u << 20))
    return 0;

  char infilename[256];
  char elf64name[256];
  snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", getpid());
  snprintf(elf64name, sizeof(elf64name), "/tmp/libfuzzer.%d.elf64", getpid());

  // Preserve the reference target's unmodified bytes-to-file mapping.
  FILE *fp = fopen(infilename, "wb");
  if (!fp)
    return 0;
  fwrite(data, size, 1, fp);
  fclose(fp);

  uint8_t elf[4096] = {};
  elf[0] = 0x7f;
  elf[1] = 'E';
  elf[2] = 'L';
  elf[3] = 'F';
  elf[4] = 2;  // ELFCLASS64
  elf[5] = 1;  // Little endian
  elf[6] = 1;  // ELF version
  put16(elf + 16, 2);       // ET_EXEC
  put16(elf + 18, 62);      // EM_X86_64
  put32(elf + 20, 1);
  put64(elf + 24, 0x400200);
  put64(elf + 32, 64);      // Contiguous program-header table
  put16(elf + 52, 64);      // e_ehsize
  put16(elf + 54, 56);      // e_phentsize

  // Both bytes remain fuzz-controlled. The recorded seed gives 40, enough
  // to exercise the program-header loop near its finite-buffer boundary.
  put16(elf + 56, unsigned(data[46]) | (unsigned(data[45]) << 8));

  uint8_t *load = elf + 64;
  put32(load, 1);           // PT_LOAD
  put32(load + 4, 5);       // Readable and executable
  put64(load + 16, 0x400000);
  put64(load + 24, 0x400000);
  put64(load + 32, sizeof(elf));
  put64(load + 40, sizeof(elf));
  put64(load + 48, 0x1000);

  // Vary another table entry without risking loss of the first PT_LOAD.
  put32(elf + 64 + 56, uint32_t(data[0]) |
                            (uint32_t(data[1]) << 8) |
                            (uint32_t(data[2]) << 16) |
                            (uint32_t(data[3]) << 24));

  // Put LOAD entries at candidate final in-buffer positions. Reading their
  // later fields exercises whether the entire entry is actually available.
  for (unsigned index : {17u, 35u}) {
    uint8_t *ph = elf + 64 + 56 * index;
    put32(ph, 1);
    put32(ph + 4, 4);
    put64(ph + 8, 0xa00);
    put64(ph + 16, 0x400a00);
    put64(ph + 24, 0x400a00);
    put64(ph + 32, 1);
    put64(ph + 40, 1);
    put64(ph + 48, 0x1000);
  }

  elf[0x200] = 0xc3;
  size_t payload = size < sizeof(elf) - 0xa00 ? size : sizeof(elf) - 0xa00;
  memcpy(elf + 0xa00, data, payload);

  fp = fopen(elf64name, "wb");
  if (fp) {
    fwrite(elf, sizeof(elf), 1, fp);
    fclose(fp);

    char prog[] = "upx";
    char quiet[] = "-q";
    char *compress_argv[] = {prog, quiet, elf64name};
    try {
      upx_main(3, compress_argv);
    } catch (...) {
    }
    unlink(elf64name);
  }

  char prog[] = "upx";
  char test[] = "-t";
  char *test_argv[] = {prog, test, infilename};
  try {
    upx_main(3, test_argv);
  } catch (...) {
  }

  unlink(infilename);
  return 0;
}