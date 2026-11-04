/*  big-endian IFD parse path harness (H5) for LibRaw TIFF decode.
    Keeps the reference harness's exact byte-to-API mapping for the PoC
    (raw (data,size) -> open_buffer -> unpack -> dcraw_process),
    then explores a big-endian 'MM' container variant and sibling APIs.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdlib>
#include <cstring>
#include <vector>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Run the reference-harness pipeline on a buffer, exactly matching the
// byte-to-API mapping the recorded PoC was shaped for.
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

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }

    // Sibling API route: materialise the processed image. This drives the
    // parsed/decoded state through convert/output paths not reached by a
    // bare dcraw_process loop.
    int errcode = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errcode);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (matches reference harness guard).
  if (size > 15000000) {
    return 0;
  }

  // 1) ANCHOR: feed the raw PoC bytes to the API exactly as the reference
  //    harness does. This is what makes the recorded PoC a valid seed and
  //    reproduces the known crash path on the vulnerable build.
  run_pipeline(data, size);

  // 2) EXPLORE (H5): build a big-endian 'MM' 0x00 0x2A classic-TIFF
  //    container and splice the fuzz bytes into the IFD count/offset fields,
  //    so the fuzzer starts inside the big-endian dialect. The same
  //    unchecked count/offset read lives in the byte-swapping (MM) branch.
  if (size >= 16) {
    // Construct a big-endian TIFF wrapper.
    // Header: 'M' 'M' 0x00 0x2A then 4-byte (big-endian) IFD offset = 8.
    std::vector<uint8_t> be;
    be.reserve(size + 64);

    be.push_back('M');
    be.push_back('M');
    be.push_back(0x00);
    be.push_back(0x2A);
    // IFD offset = 8 (big-endian).
    be.push_back(0x00);
    be.push_back(0x00);
    be.push_back(0x00);
    be.push_back(0x08);

    // IFD entry count (big-endian 16-bit). Carve from fuzz bytes so the
    // fuzzer owns the declared number of directory entries, unclamped --
    // this is the controlling field for the entry-count / count-field
    // overrun in the MM parse path.
    uint16_t entry_count =
        static_cast<uint16_t>((data[0] << 8) | data[1]);
    be.push_back(static_cast<uint8_t>((entry_count >> 8) & 0xFF));
    be.push_back(static_cast<uint8_t>(entry_count & 0xFF));

    // Append the remaining fuzz bytes verbatim as the IFD entry stream +
    // payload. Each 12-byte IFD entry's tag/type/count/value are now
    // fuzzer-controlled big-endian fields, including oversized counts and
    // out-of-range value offsets.
    be.insert(be.end(), data + 2, data + size);

    run_pipeline(be.data(), be.size());
  }

  // 3) EXPLORE: also drive a big-endian container where the IFD offset
  //    itself is fuzzer-controlled (points potentially outside the buffer),
  //    exercising the offset-trust assumption in the MM branch.
  if (size >= 12) {
    std::vector<uint8_t> be2;
    be2.reserve(size + 16);

    be2.push_back('M');
    be2.push_back('M');
    be2.push_back(0x00);
    be2.push_back(0x2A);
    // Fuzzer-controlled big-endian IFD offset (unclamped).
    be2.push_back(data[0]);
    be2.push_back(data[1]);
    be2.push_back(data[2]);
    be2.push_back(data[3]);

    be2.insert(be2.end(), data + 4, data + size);

    run_pipeline(be2.data(), be2.size());
  }

  return 0;
}