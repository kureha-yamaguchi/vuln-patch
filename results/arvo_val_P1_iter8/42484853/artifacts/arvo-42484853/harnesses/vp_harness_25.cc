#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

// Run the full reference pipeline on a raw buffer exactly as the
// reference harness does: open_buffer -> unpack -> dcraw_process.
static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000)
    return;

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS)
    return;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return;

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};
  const int n = static_cast<int>(sizeof(options) / sizeof(options[0]));

  for (int i = 0; i < n; i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS)
      return;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- Anchor: feed the raw PoC bytes to the API exactly as the
  // reference harness does, so the seed PoC triggers the original crash. ----
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // ---- Explore (H2): build a big-endian (MM) TIFF container and splice
  // the fuzz bytes into the IFD area, so the parser takes the byte-swapping
  // branch while the entry-count / offset fields remain fuzzer-controlled. ----
  if (size >= 8 && size <= 15000000) {
    // Determine whether the original input already looks like a TIFF header.
    // If it's little-endian II, produce a big-endian mirror; otherwise just
    // prepend a big-endian header in front of the payload.
    std::string be;
    be.reserve(size + 8);

    // Big-endian magic + version + IFD offset = 8.
    be.push_back('M');
    be.push_back('M');
    be.push_back('\x00');
    be.push_back('\x2A');

    // Big-endian 4-byte offset to the first IFD = 8 (right after header).
    be.push_back('\x00');
    be.push_back('\x00');
    be.push_back('\x00');
    be.push_back('\x08');

    // Append the fuzzer-controlled body. If the original had a TIFF header,
    // skip its first 8 bytes so the payload lines up as IFD data; otherwise
    // take the whole thing. Either way the entry-count/offset fields come
    // straight from the fuzz input and are NOT clamped.
    size_t skip = 0;
    if (size >= 2 &&
        ((data[0] == 'I' && data[1] == 'I') ||
         (data[0] == 'M' && data[1] == 'M'))) {
      skip = (size >= 8) ? 8 : size;
    }
    be.append(reinterpret_cast<const char *>(data + skip), size - skip);

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}