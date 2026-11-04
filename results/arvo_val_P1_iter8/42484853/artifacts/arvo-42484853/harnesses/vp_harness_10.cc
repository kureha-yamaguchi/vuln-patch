/*  Based on libraw_fuzzer.cc (Apache-2.0). */

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Drive the given raw buffer through the full LibRaw decode pipeline,
// exactly the way the reference harness does.
static void run_pipeline(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng,     Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // --- ANCHOR ---
  // Feed the raw fuzz bytes to the API exactly as the reference harness does.
  // The recorded PoC (II*\0, little-endian TIFF) reaches the vulnerable
  // TIFF directory-parsing code through this call path unchanged.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // --- EXPLORE: H2, big-endian MM TIFF variant ---
  // Build a big-endian TIFF container whose header forces the parser down
  // the byte-swapping MM branch, then splice the fuzz bytes into the IFD
  // region so the entry-count / per-tag count/type/offset fields (which
  // control the unchecked 4-byte reads) are fuzzer-owned and big-endian.
  //
  // We only attempt this when there is enough payload to form a plausible
  // directory; the fuzzer owns the controlling fields, we do not clamp them.
  if (size >= 16) {
    // Reserve a modest header; splice remaining fuzz bytes after it.
    std::string mm;
    mm.reserve(size + 8);

    // Big-endian TIFF magic + version: 'MM' 0x00 0x2A
    mm.push_back('M');
    mm.push_back('M');
    mm.push_back('\x00');
    mm.push_back('\x2A');

    // 4-byte big-endian offset to first IFD == 8 (immediately follows header).
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x08');

    // Append the fuzz-controlled bytes as the IFD body. The first 2 bytes
    // become the big-endian directory entry count, the following 12-byte
    // groups become directory entries (tag/type/count/value-offset), all
    // interpreted through the big-endian decode path. These are left
    // entirely under fuzzer control so counts/offsets can exceed the buffer.
    mm.append(reinterpret_cast<const char *>(data), size);

    try {
      run_pipeline(mm.data(), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}