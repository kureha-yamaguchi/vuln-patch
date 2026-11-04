#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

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

// Drive one buffer through the full LibRaw decode pipeline, exactly the way the
// reference harness maps bytes->API, so the recorded PoC remains a valid seed.
static void run_pipeline(const uint8_t *buf, size_t len) {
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

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

// H5: big-endian ('MM' 0x00 0x2A) variant of the classic TIFF container.
// We take the fuzzed input, which (seeded with the PoC) is a little-endian
// 'II*' TIFF, and produce a byte-swapped-header big-endian twin so the MM
// branch of the IFD parser is exercised with fuzzer-owned count/offset fields.
// We only flip the 4 header bytes; the rest of the body is left to the fuzzer
// to mutate into valid big-endian structure, so the unchecked count/offset
// read is reachable through the MM path.
static void run_big_endian_variant(const uint8_t *data, size_t size) {
  if (size < 8) {
    return;
  }

  std::vector<uint8_t> be(data, data + size);

  // Force a big-endian classic TIFF header: 'MM' 0x00 0x2A.
  be[0] = 'M';
  be[1] = 'M';
  be[2] = 0x00;
  be[3] = 0x2A;

  // The next 4 bytes are the IFD offset. In the original little-endian PoC
  // they are stored LE; byte-swap them to big-endian so the MM parser reads
  // the same logical offset and reaches the IFD entry loop.
  uint8_t o0 = be[4], o1 = be[5], o2 = be[6], o3 = be[7];
  be[4] = o3;
  be[5] = o2;
  be[6] = o1;
  be[7] = o0;

  run_pipeline(be.data(), be.size());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ANCHOR: feed the raw bytes to the API exactly as the reference harness
  // does, so the recorded PoC still reaches the known crash site.
  run_pipeline(data, size);

  // EXPLORE (H5): drive the same bytes through the big-endian IFD parse path
  // by building a 'MM' 0x00 0x2A container around the fuzzed payload. On the
  // fixed build (where the anchored crash is gone) the fuzzer explores the
  // MM branch of the strip/count/offset readers from here.
  run_big_endian_variant(data, size);

  return 0;
}