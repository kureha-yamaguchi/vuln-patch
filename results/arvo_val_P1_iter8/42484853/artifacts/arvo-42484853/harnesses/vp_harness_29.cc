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
                                    Dcb,    Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS)
      return;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ANCHOR: feed the raw PoC bytes to the decoder exactly as the reference
  // harness does — same (data, size), no prefix, no re-encoding. This keeps the
  // recorded PoC a valid seed and reproduces the original little-endian path.
  try {
    run_pipeline(data, size);
  } catch (...) {
    // library may throw; swallow to avoid harness faults.
  }

  // EXPLORE (H2): build a big-endian MM container so the parser takes the
  // byte-swapping branch, and splice the fuzz bytes into the IFD region so the
  // fuzzer owns the big-endian entry count and entry fields. We only do this
  // when there is enough payload to form a header, and we keep it as a separate
  // decode on a separate LibRaw instance so the anchor above is untouched.
  if (size >= 16 && size <= 15000000) {
    // Classic TIFF big-endian header:
    //   0: 'M','M'  byte order (big-endian)
    //   2: 0x00 0x2A  magic 42
    //   4: 4-byte big-endian offset to first IFD (point at byte 8)
    // Then the fuzzer-owned bytes follow, becoming the IFD entry count and
    // 12-byte entries, whose count/type/offset fields are decoded through the
    // MM branch without the little-endian path's bounds handling.
    std::string be;
    be.reserve(size);
    be.push_back('M');
    be.push_back('M');
    be.push_back('\x00');
    be.push_back('\x2A');
    be.push_back('\x00');
    be.push_back('\x00');
    be.push_back('\x00');
    be.push_back('\x08');
    // Append the remainder of the fuzz input as the IFD body. Skip the first
    // 8 bytes of the PoC (its own II header) so mutations drive the IFD fields
    // directly; the fuzzer still controls everything after offset 8.
    be.append(reinterpret_cast<const char *>(data) + 8, size - 8);

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
    } catch (...) {
    }
  }

  // EXPLORE: also drive a big-endian variant where the entry-count/offset
  // fields are taken straight from the leading fuzz bytes (no II-header skip),
  // giving the fuzzer a second lever on the MM decode path.
  if (size >= 8 && size <= 15000000) {
    std::string be2;
    be2.reserve(size + 8);
    be2.push_back('M');
    be2.push_back('M');
    be2.push_back('\x00');
    be2.push_back('\x2A');
    be2.push_back('\x00');
    be2.push_back('\x00');
    be2.push_back('\x00');
    be2.push_back('\x08');
    be2.append(reinterpret_cast<const char *>(data), size);

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(be2.data()), be2.size());
    } catch (...) {
    }
  }

  return 0;
}