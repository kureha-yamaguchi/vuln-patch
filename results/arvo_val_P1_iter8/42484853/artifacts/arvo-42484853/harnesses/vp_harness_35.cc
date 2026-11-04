#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2 exploration: drive the same libraw decode pipeline the reference harness
// uses, but also feed the fuzzer a chance to steer the parser into the
// big-endian (MM) TIFF branch. The PoC's byte-to-API mapping is preserved
// EXACTLY: (data, size) is passed straight into open_buffer the same way the
// reference harness does, so the recorded little-endian (II) PoC still
// triggers immediately. Around that anchor, we additionally try a
// big-endian-mangled copy of the same bytes on a second LibRaw instance so
// the MM decode path gets exercised by the fuzzer's mutations.

static void run_pipeline(const char *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  static const int options[] = {0, 1, 2, 3, 4, 11, 12};
  const int num_options = sizeof(options) / sizeof(options[0]);

  for (int i = 0; i < num_options; i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];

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

  // ---- ANCHOR ----
  // Feed the raw bytes to the decoder exactly as the reference harness does.
  // This keeps the recorded little-endian (II) PoC a valid immediate trigger.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORE (H2: big-endian MM branch) ----
  // Build a copy whose TIFF byte-order mark forces the MM (big-endian) decode
  // path, so the same count/offset parsing logic is exercised through the
  // byte-swapping branch. We only flip the header's endianness mark + version
  // word; the rest of the bytes (the fuzzer-owned IFD count/offset/tag fields)
  // are carried through unchanged, letting libFuzzer mutate them freely.
  if (size >= 8) {
    std::string mm;
    try {
      mm.assign(reinterpret_cast<const char *>(data), size);
    } catch (...) {
      return 0;
    }

    // Classic TIFF header: bytes 0..1 byte order, 2..3 magic 42,
    // 4..7 offset to first IFD.
    // If the PoC is II*\0 little-endian, re-express the header as big-endian
    // MM\0* and byte-swap the 4-byte IFD offset so the MM parser reaches the
    // same directory data.
    unsigned char b0 = (unsigned char)mm[0];
    unsigned char b1 = (unsigned char)mm[1];

    bool looks_le = (b0 == 'I' && b1 == 'I');
    bool looks_be = (b0 == 'M' && b1 == 'M');

    if (looks_le || looks_be || size >= 8) {
      // Force big-endian mark + version.
      mm[0] = 'M';
      mm[1] = 'M';
      mm[2] = 0x00;
      mm[3] = 0x2A;

      // If the source looked little-endian, byte-swap the IFD offset so the
      // big-endian reader lands on the same directory the PoC intended.
      if (looks_le) {
        unsigned char o0 = (unsigned char)mm[4];
        unsigned char o1 = (unsigned char)mm[5];
        unsigned char o2 = (unsigned char)mm[6];
        unsigned char o3 = (unsigned char)mm[7];
        mm[4] = (char)o3;
        mm[5] = (char)o2;
        mm[6] = (char)o1;
        mm[7] = (char)o0;
      }

      try {
        run_pipeline(mm.data(), mm.size());
      } catch (...) {
        return 0;
      }
    }
  }

  return 0;
}