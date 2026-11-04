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

static void run_pipeline(const uint8_t *buf, size_t len) {
  // Input less than 15mb
  if (len > 15000000) {
    return;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- Anchor: feed the raw bytes exactly as the reference harness does.
  // The recorded PoC (little-endian II* TIFF) reaches the decoder unchanged,
  // so the seed still triggers the original crash immediately.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // ---- Explore (H2): build a big-endian MM TIFF container so the parser
  // takes the byte-swapping branch, and splice the fuzz bytes into the
  // IFD-count / entry fields. The fixed magic/version/IFD-offset make the
  // library start inside the MM dialect; the fuzzer owns everything after.
  if (size >= 8) {
    std::string mm;
    mm.reserve(size + 8);

    // Big-endian TIFF header: 'MM' 0x00 0x2A, then 4-byte IFD offset = 8.
    static const uint8_t mm_header[8] = {
        0x4D, 0x4D,             // 'MM' big-endian
        0x00, 0x2A,             // 42
        0x00, 0x00, 0x00, 0x08  // offset to first IFD (big-endian) = 8
    };
    mm.append(reinterpret_cast<const char *>(mm_header), 8);

    // Append the fuzz payload after the header. The bytes starting at
    // offset 8 become the IFD: first 2 bytes are the big-endian entry count,
    // then 12-byte entries (type/count/value-offset) — all fuzzer-controlled,
    // unclamped, so the MM decode path reads them through the swap branch.
    if (size > 8) {
      mm.append(reinterpret_cast<const char *>(data + 8), size - 8);
    }

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}