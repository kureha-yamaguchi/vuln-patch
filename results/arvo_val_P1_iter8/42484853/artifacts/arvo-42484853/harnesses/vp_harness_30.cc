#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

static void run_pipeline(const char *buf, size_t len) {
  try {
    LibRaw lib_raw;

    int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
    if (result != LIBRAW_SUCCESS) {
      return;
    }

    result = lib_raw.unpack();
    if (result != LIBRAW_SUCCESS) {
      return;
    }

    static const InterpolationOptions options[] = {
        Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
    const int n = static_cast<int>(sizeof(options) / sizeof(options[0]));

    for (int i = 0; i < n; i++) {
      lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
      result = lib_raw.dcraw_process();
      if (result != LIBRAW_SUCCESS) {
        return;
      }
    }
  } catch (...) {
    return;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // 1) ANCHOR: feed raw (data, size) exactly as the reference harness does.
  //    This keeps the recorded little-endian (II) PoC a valid trigger.
  run_pipeline(reinterpret_cast<const char *>(data), size);

  // 2) EXPLORE (H2): build a big-endian MM TIFF container so the parser takes
  //    the byte-swapping branch, splicing the fuzz bytes into the IFD fields.
  //    We only do this when there is enough payload to carry an IFD so we
  //    don't waste cycles on tiny inputs.
  if (size >= 16) {
    // Header: 'MM' 0x00 0x2A  <4-byte big-endian IFD offset = 8>
    std::vector<uint8_t> be;
    be.reserve(size + 16);

    be.push_back('M');
    be.push_back('M');
    be.push_back(0x00);
    be.push_back(0x2A);
    // IFD offset = 8 (big-endian)
    be.push_back(0x00);
    be.push_back(0x00);
    be.push_back(0x00);
    be.push_back(0x08);

    // Now the IFD starts at offset 8. Let the fuzzer own the entry-count and
    // the directory entries: splice the remaining fuzz bytes verbatim, which
    // in big-endian interpretation become count/type/value fields read via the
    // swapping branch. We take the fuzz bytes starting after the 8-byte header
    // region of the original input so mutations of the PoC flow straight into
    // the IFD body.
    size_t off = (size > 8) ? 8 : 0;
    for (size_t i = off; i < size; i++) {
      be.push_back(data[i]);
    }

    run_pipeline(reinterpret_cast<const char *>(be.data()), be.size());
  }

  // 3) EXPLORE: also hand the fuzzer a MM header stitched directly in front of
  //    the whole original payload (including its own II magic), giving a second
  //    distinct big-endian route whose IFD fields are entirely fuzzer-owned.
  if (size >= 8) {
    std::vector<uint8_t> be2;
    be2.reserve(size + 8);
    be2.push_back('M');
    be2.push_back('M');
    be2.push_back(0x00);
    be2.push_back(0x2A);
    be2.push_back(0x00);
    be2.push_back(0x00);
    be2.push_back(0x00);
    be2.push_back(0x08);
    for (size_t i = 0; i < size; i++) {
      be2.push_back(data[i]);
    }
    run_pipeline(reinterpret_cast<const char *>(be2.data()), be2.size());
  }

  return 0;
}