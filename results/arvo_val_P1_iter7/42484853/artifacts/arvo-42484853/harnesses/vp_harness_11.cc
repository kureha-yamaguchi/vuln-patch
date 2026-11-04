/*  Harness for LibRaw TIFF IFD parser — H2: big-endian (MM\0*) branch.
 *  Keeps the reference harness byte-to-API mapping for the PoC exactly:
 *  pass (data,size) straight to open_buffer, then unpack, then dcraw_process.
 *  Exploration: additionally drive a big-endian variant container built from
 *  the same fuzz bytes through a second LibRaw instance.
 */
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

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same guard as reference harness).
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR ----
  // Feed the raw PoC bytes to the API exactly like the reference harness.
  // This keeps the recorded PoC a valid crashing seed.
  run_pipeline(reinterpret_cast<const char *>(data), size);

  // ---- EXPLORE: H2 big-endian (MM\0*) classic-TIFF branch ----
  // Build a big-endian TIFF container from the same fuzz bytes so the reader
  // takes the byte-swapped IFD parse path. The fuzzer owns the tag type,
  // value-count and value/offset fields (big-endian layout) via its mutations
  // of the payload region, exercising the swapped count/offset trust.
  if (size >= 2) {
    std::vector<unsigned char> be;
    be.reserve(size + 16);

    // Big-endian byte order mark + classic TIFF magic (42).
    be.push_back('M');
    be.push_back('M');
    be.push_back(0x00);
    be.push_back(0x2A);

    // Big-endian IFD offset = 8 (header is 8 bytes), so the first IFD sits
    // immediately after the header, where we splice the fuzz-controlled bytes.
    be.push_back(0x00);
    be.push_back(0x00);
    be.push_back(0x00);
    be.push_back(0x08);

    // Everything after the first 2 bytes of the input becomes the IFD body:
    // the big-endian entry count, entries (tag/type/count/value-offset) and
    // any referenced arrays. The fuzzer controls all of it, including the
    // count fields that the swapped parser trusts without bounding.
    be.insert(be.end(), data + 2, data + size);

    run_pipeline(reinterpret_cast<const char *>(be.data()), be.size());
  }

  return 0;
}