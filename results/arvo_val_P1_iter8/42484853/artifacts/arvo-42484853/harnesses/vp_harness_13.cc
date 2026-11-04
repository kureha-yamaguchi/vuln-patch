#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2 sibling of the TIFF count/offset global-buffer-overflow.
//
// Anchor: feed the raw (data, size) bytes to LibRaw exactly the way the
// reference harness does -- open_buffer(data, size), unpack(), then
// dcraw_process() across the interpolation modes. The recorded PoC is a
// little-endian "II" TIFF and must reach the decoder unmodified, so the
// primary call path is byte-for-byte identical to the reference harness.
//
// Explore: on a second pass, if the fuzzer-provided bytes do not already
// start with a TIFF magic, splice a big-endian "MM\0*" header plus a
// big-endian IFD offset onto the front and drive the SAME API with that
// buffer, so the parser takes the MM byte-swapping branch. The entry
// count and entry fields remain fuzzer-owned (unclamped) so the
// unchecked big-endian 4-byte reads can be driven past the buffer.

static void drive(const uint8_t *buf, size_t len) {
  if (len > 15000000) {
    return;
  }

  LibRaw lib_raw;

  int result;
  try {
    result = lib_raw.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  } catch (...) {
    return;
  }
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  try {
    result = lib_raw.unpack();
  } catch (...) {
    return;
  }
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  const int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    try {
      lib_raw.output_params_ptr()->user_qual = options[i];
      result = lib_raw.dcraw_process();
    } catch (...) {
      return;
    }
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // 1) ANCHOR: feed the PoC bytes to the API exactly as the reference does.
  drive(data, size);

  // 2) EXPLORE (H2): construct a big-endian MM TIFF container around the
  //    fuzz bytes so the MM decode branch is exercised. The IFD entry count
  //    and entry fields come straight from the fuzz input and are left
  //    unclamped so an oversized count/offset can drive the unchecked
  //    big-endian 4-byte read past the mapped buffer.
  if (size >= 8) {
    // Treat first 4 bytes of the fuzz input as the big-endian IFD offset
    // (fuzzer-owned, unvalidated). Everything after the header is payload.
    std::string be;
    be.reserve(size + 8);

    // Big-endian magic + version: "MM" 0x00 0x2A
    be.push_back('M');
    be.push_back('M');
    be.push_back('\x00');
    be.push_back('\x2A');

    // Big-endian 4-byte offset to first IFD, carved from fuzz bytes.
    be.push_back(static_cast<char>(data[0]));
    be.push_back(static_cast<char>(data[1]));
    be.push_back(static_cast<char>(data[2]));
    be.push_back(static_cast<char>(data[3]));

    // Remaining fuzz bytes become the IFD / tag data region (entry count,
    // 12-byte entries, value arrays, next-IFD pointer) -- all fuzzer-owned.
    be.append(reinterpret_cast<const char *>(data + 4), size - 4);

    drive(reinterpret_cast<const uint8_t *>(be.data()), be.size());
  }

  return 0;
}