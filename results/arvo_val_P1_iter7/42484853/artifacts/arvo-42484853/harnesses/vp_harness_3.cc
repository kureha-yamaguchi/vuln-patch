#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <libraw.h>

// H2: big-endian IFD parser (MM\0*) sibling of the classic TIFF
// count/offset-trust global-buffer-overflow. We keep the reference
// harness's exact byte-to-API mapping for the PoC (feed (data,size)
// straight into open_buffer and run the same decode pipeline), so the
// recorded PoC still triggers immediately. Around that anchor we also
// synthesize a big-endian TIFF container from the fuzz bytes to let
// the fuzzer start inside the MM\0* dialect.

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
  if (len == 0 || len > 15000000) {
    return;
  }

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
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // --- Anchor: exact reference mapping. The recorded PoC crashes here. ---
  run_pipeline(data, size);

  // --- Explore H2: coerce a big-endian (MM\0*) TIFF container ---
  // Build a buffer whose header is fixed big-endian, and splice the fuzz
  // bytes into the IFD fields (count/type/value-offset) that drive the
  // trust-the-count-without-bound code path on the byte-swapped branch.
  // The fuzzer owns the entry contents in big-endian order.
  if (size >= 16) {
    // Reserve room for an 8-byte header; the remaining fuzz bytes become
    // the directory payload. Keep this cheap and bounded.
    size_t payload = size; // whole input reused as directory region
    size_t total = 8 + payload;
    if (total <= 15000000) {
      uint8_t *buf = static_cast<uint8_t *>(malloc(total));
      if (buf) {
        // Big-endian TIFF header: 'MM' 00 2A, then 4-byte IFD offset = 8
        buf[0] = 'M';
        buf[1] = 'M';
        buf[2] = 0x00;
        buf[3] = 0x2A;        // magic 42, big-endian
        buf[4] = 0x00;
        buf[5] = 0x00;
        buf[6] = 0x00;
        buf[7] = 0x08;        // IFD offset = 8 (immediately after header)

        // The IFD itself (entry count + entries + tag value/offset arrays)
        // is entirely fuzz-controlled in big-endian layout. The library's
        // MM-branch reads the big-endian entry count at buf[8..9] and then
        // each entry's big-endian type/count/value-offset without bounding
        // against `total`, which is the sibling site under test.
        memcpy(buf + 8, data, payload);

        run_pipeline(buf, total);
        free(buf);
      }
    }
  }

  // --- Explore: flip an existing II header to MM to swap the branch ---
  // If the input already looks like a classic little-endian TIFF, produce a
  // byte-order-marked big-endian twin so the swapped parser walks the same
  // count/offset fields the PoC exercised on the LE path.
  if (size >= 8 && data[0] == 'I' && data[1] == 'I') {
    uint8_t *buf = static_cast<uint8_t *>(malloc(size));
    if (buf) {
      memcpy(buf, data, size);
      buf[0] = 'M';
      buf[1] = 'M';
      // magic bytes 2A 00 (LE) -> 00 2A (BE)
      buf[2] = 0x00;
      buf[3] = 0x2A;
      run_pipeline(buf, size);
      free(buf);
    }
  }

  return 0;
}