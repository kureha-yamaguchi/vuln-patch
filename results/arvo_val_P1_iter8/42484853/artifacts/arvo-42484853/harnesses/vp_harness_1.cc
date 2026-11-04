#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

#include <cstdlib>
#include <cstring>

// H2: big-endian (MM) TIFF variant.
//
// The reference harness feeds (data, size) straight into LibRaw::open_buffer,
// which dispatches to the TIFF/DNG parser. The recorded PoC is a little-endian
// (II) TIFF. This harness forces the big-endian (MM) decode branch by emitting
// a fixed 'MM\0\x2A' magic plus a big-endian IFD offset, then splicing the
// fuzzer-owned bytes in as the IFD body (entry count + 12-byte entries + tag
// value data). The entry count and per-entry count/type/offset fields are left
// entirely to the fuzzer so the unchecked 4-byte reads in the MM path can run
// past the end of the in-memory buffer.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // Build a big-endian TIFF container: 8-byte header followed by the fuzzer
  // payload acting as the IFD region. The header is fixed so the parser always
  // takes the MM branch; everything downstream (entry count, entry fields,
  // next-IFD offset, tag data) is fuzzer-controlled.
  //
  // Header layout (big-endian):
  //   [0..1]  'MM'  byte-order mark
  //   [2..3]  0x002A  magic version
  //   [4..7]  offset to first IFD = 8 (points at the fuzz payload)
  static const uint8_t kHeader[8] = {
      0x4D, 0x4D, 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08};

  const size_t total = sizeof(kHeader) + size;
  uint8_t *buf = static_cast<uint8_t *>(malloc(total ? total : 1));
  if (!buf) {
    return 0;
  }
  memcpy(buf, kHeader, sizeof(kHeader));
  if (size) {
    memcpy(buf + sizeof(kHeader), data, size);
  }

  try {
    LibRaw lib_raw;

    int result = lib_raw.open_buffer(
        reinterpret_cast<char *>(buf), total);
    if (result != LIBRAW_SUCCESS) {
      free(buf);
      return 0;
    }

    result = lib_raw.unpack();
    if (result != LIBRAW_SUCCESS) {
      free(buf);
      return 0;
    }

    // Drive the same parsed state through the processing pipeline, exercising
    // several interpolation modes so metadata-derived offsets get consumed.
    static const int options[] = {0, 1, 2, 3, 4, 11, 12};
    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i) {
      lib_raw.output_params_ptr()->user_qual = options[i];
      result = lib_raw.dcraw_process();
      if (result != LIBRAW_SUCCESS) {
        break;
      }
    }

    lib_raw.recycle();
  } catch (...) {
    free(buf);
    return 0;
  }

  free(buf);
  return 0;
}