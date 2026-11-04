/*  H2 sibling-bug harness for LibRaw TIFF parser root cause.
    Keeps the reference harness byte-to-API mapping for the PoC exactly:
    (data, size) -> open_buffer -> unpack -> dcraw_process over all qual modes.
    Then explores the big-endian (MM) decode branch by constructing a second
    buffer with an MM header spliced around the fuzz-controlled fields and
    driving the same decode API.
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

static void run_decode(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng,  Ppg,        Ahd,
                                    Dcb,    Dht,  AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same as reference harness).
  if (size > 15000000) {
    return 0;
  }

  // ---- PRIMARY PATH: exactly the reference harness mapping. ----
  // This feeds the recorded PoC bytes directly so the seed still triggers
  // the original little-endian site.
  try {
    run_decode(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORATION: big-endian (MM) decode branch. ----
  // Build a second buffer: fixed MM magic + big-endian IFD offset, then
  // splice the fuzz-controlled IFD count / entry fields from the input.
  // The fuzzer owns every byte after the header, including the big-endian
  // entry count and per-entry count/offset fields, so the unchecked
  // 4-byte reads in the MM branch are driven directly.
  if (size >= 8) {
    try {
      std::vector<unsigned char> mm;
      mm.reserve(size + 8);

      // Big-endian TIFF header: 'MM' 0x00 0x2A, IFD offset = 8.
      mm.push_back(0x4D);  // 'M'
      mm.push_back(0x4D);  // 'M'
      mm.push_back(0x00);
      mm.push_back(0x2A);
      mm.push_back(0x00);
      mm.push_back(0x00);
      mm.push_back(0x00);
      mm.push_back(0x08);

      // Append the fuzz bytes verbatim as the IFD region (and beyond).
      // Skip the first 8 bytes of the PoC which are its own II header, so
      // the fuzzer's mutated count/offset fields land where the MM parser
      // reads them.
      for (size_t i = 8; i < size; i++) {
        mm.push_back(data[i]);
      }

      run_decode(reinterpret_cast<const char *>(mm.data()), mm.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}