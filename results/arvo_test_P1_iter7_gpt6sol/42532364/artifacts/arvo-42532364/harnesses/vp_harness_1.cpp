#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include "../src/headers.h"
#include "../src/conf.h"
#include "../src/file.h"
#include "../src/packmast.h"

#include <vector>

enum OpenMode { RO_MUST_EXIST, WO_MUST_EXIST_TRUNCATE, WO_MUST_CREATE, WO_CREATE_OR_TRUNCATE };

static uint32_t read32(const uint8_t *p) {
  return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
         (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static void write16(std::vector<uint8_t> &v, size_t at, uint16_t x) {
  v[at] = uint8_t(x);
  v[at + 1] = uint8_t(x >> 8);
}

static void write32(std::vector<uint8_t> &v, size_t at, uint32_t x) {
  v[at] = uint8_t(x);
  v[at + 1] = uint8_t(x >> 8);
  v[at + 2] = uint8_t(x >> 16);
  v[at + 3] = uint8_t(x >> 24);
}

static bool write_input(const char *name, const uint8_t *data, size_t size) {
  FILE *fp = fopen(name, "wb");
  if (!fp)
    return false;
  bool ok = fwrite(data, size, 1, fp) == 1;
  if (fclose(fp) != 0)
    ok = false;
  return ok;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 512 || size > 131072)
    return 0;

  char infilename[256];
  char outfilename[256];
  snprintf(infilename, sizeof(infilename), "/tmp/libfuzzer.%d", getpid());
  snprintf(outfilename, sizeof(outfilename),
           "/tmp/libfuzzer.%d.decompressed", getpid());

  // Locate the packed l_info followed by p_info and the legacy eight-byte
  // b_info. Keep the compressed stream from this input; the newer layout
  // inserts its four control bytes immediately before that stream.
  size_t binfo = size;
  for (size_t i = 0; i + 32 <= size; ++i) {
    if (data[i] != 'U' || data[i + 1] != 'P' ||
        data[i + 2] != 'X' || data[i + 3] != '!')
      continue;
    size_t candidate = i + 12 + 12;
    uint32_t unc = read32(data + candidate);
    uint32_t cpr = read32(data + candidate + 4);
    if (unc != 0 && cpr != 0 && cpr <= size &&
        candidate + 8 + cpr <= size) {
      binfo = candidate;
      break;
    }
  }

  if (binfo != size) {
    std::vector<uint8_t> generated(data, data + size);

    // Retain the PoC's ELF32/i386 executable dialect even when mutations
    // damage its fixed identification fields. Its section-header fields,
    // including out-of-range values, come directly from the fuzz input.
    const uint8_t ident[] = {0x7f, 'E', 'L', 'F', 1, 1, 1};
    for (size_t i = 0; i < sizeof(ident); ++i)
      generated[i] = ident[i];
    write16(generated, 16, 2);   // ET_EXEC
    write16(generated, 18, 3);   // EM_386
    write32(generated, 20, 1);
    write32(generated, 24, 0x401180); // Select the newer b_info layout.
    write32(generated, 28, 52);       // Contiguous ELF and program headers.
    write16(generated, 40, 52);
    write16(generated, 42, 32);
    write16(generated, 44, 2);

    write32(generated, 32, read32(data + 32)); // e_shoff
    write16(generated, 46, uint16_t(data[46] | (uint16_t(data[47]) << 8)));
    write16(generated, 48, uint16_t(data[48] | (uint16_t(data[49]) << 8)));
    write16(generated, 50, uint16_t(data[50] | (uint16_t(data[51]) << 8)));

    const uint8_t new_binfo_fields[] = {
        data[25], data[26], data[27], data[37]
    };
    generated.insert(generated.begin() + binfo + 8,
                     new_binfo_fields,
                     new_binfo_fields + sizeof(new_binfo_fields));

    if (write_input(infilename, generated.data(), generated.size())) {
      char prog[] = "upx";
      char quiet[] = "-q";
      char test[] = "-t";
      char *test_argv[] = {prog, quiet, test, infilename};
      try {
        upx_main(4, test_argv);
      } catch (...) {
      }

      unlink(outfilename);
      char decompress[] = "-d";
      char output_option[] = "-o";
      char *decompress_argv[] = {
          prog, quiet, decompress, output_option, outfilename, infilename
      };
      try {
        upx_main(6, decompress_argv);
      } catch (...) {
      }
      unlink(outfilename);
    }
  }

  // Preserve the reference target's unchanged bytes-to-file-to-API route
  // for the recorded seed as well as mutations of it.
  if (write_input(infilename, data, size)) {
    char prog[] = "upx";
    char test[] = "-t";
    char *argv_data[] = {prog, test, infilename};
    try {
      upx_main(3, argv_data);
    } catch (...) {
    }
  }

  unlink(infilename);
  unlink(outfilename);
  return 0;
}