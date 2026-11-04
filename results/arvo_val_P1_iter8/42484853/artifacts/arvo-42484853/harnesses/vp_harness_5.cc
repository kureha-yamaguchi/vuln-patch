#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// H2 sibling: drive the same decode path as the reference harness, but also
// exercise the big-endian (MM) TIFF branch by splicing the fuzz payload into
// a big-endian TIFF container and feeding that to the same open_buffer API.
//
// The PoC bytes are passed to the API EXACTLY as the reference harness does
// (raw (data,size) into open_buffer, then unpack, then dcraw_process over the
// interpolation options). This preserves the seed's bytes-to-API mapping so
// the recorded PoC still triggers, while the second pass opens a route into
// the MM decode branch.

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
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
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
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same guard as the reference harness).
  if (size > 15000000) {
    return 0;
  }

  // --- ANCHOR: feed the raw bytes exactly like the reference harness ---
  // This keeps the recorded PoC a valid seed that reaches the crash site.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // --- EXPLORE: H2 big-endian (MM) TIFF variant ---
  // Build a big-endian TIFF container in-harness and splice the fuzz payload
  // into the IFD region so the parser takes the MM byte-swapping branch.
  // The fuzzer owns the big-endian entry count / entry fields that drive the
  // unchecked count/offset reads.
  if (size >= 8) {
    // Reserve a small header; put the IFD at offset 8.
    const size_t kHeader = 8;
    size_t payload = size;
    size_t total = kHeader + payload;

    char *buf = static_cast<char *>(malloc(total));
    if (buf) {
      // Big-endian TIFF magic: 'MM' 0x00 0x2A
      buf[0] = 0x4D;  // 'M'
      buf[1] = 0x4D;  // 'M'
      buf[2] = 0x00;
      buf[3] = 0x2A;
      // Big-endian 4-byte offset to first IFD = 8.
      buf[4] = 0x00;
      buf[5] = 0x00;
      buf[6] = 0x00;
      buf[7] = 0x08;

      // The rest of the file is the fuzz payload verbatim: the first 2 bytes
      // become the big-endian IFD entry count, then 12-byte entries follow,
      // all under fuzzer control so the count/type/offset fields are
      // unconstrained.
      memcpy(buf + kHeader, data, payload);

      try {
        run_pipeline(buf, total);
      } catch (...) {
        free(buf);
        return 0;
      }

      free(buf);
    }
  }

  return 0;
}