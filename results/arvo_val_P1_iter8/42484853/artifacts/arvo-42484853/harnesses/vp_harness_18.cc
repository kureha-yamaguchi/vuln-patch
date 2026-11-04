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
  if (len > 15000000) {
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
  // ---- Anchor: feed the raw bytes exactly the way the reference harness
  // does, so the recorded little-endian (II*) PoC remains a valid crashing
  // seed and is driven down the exact same open_buffer/unpack/dcraw_process
  // path. ----
  run_pipeline(data, size);

  // ---- Explore H2: drive the SAME parsed state through the big-endian (MM)
  // decode branch of the TIFF parser.  We build a copy of the input and, if it
  // begins with a little-endian TIFF signature "II" / "II*\0", rewrite only the
  // byte-order mark (and version marker) to the big-endian form "MM" / "MM\0*"
  // and byte-swap the 16-bit version and the 32-bit first-IFD offset so the
  // parser takes the MM branch.  Every count/offset field inside the IFDs is
  // left under the fuzzer's control (not clamped) so the unchecked 4-byte read
  // can fire on the big-endian path. ----
  if (size >= 8 && size <= 15000000) {
    const uint8_t b0 = data[0];
    const uint8_t b1 = data[1];
    bool looks_tiff =
        (b0 == 'I' && b1 == 'I') || (b0 == 'M' && b1 == 'M');
    if (looks_tiff) {
      std::string copy(reinterpret_cast<const char *>(data), size);

      if (b0 == 'I' && b1 == 'I') {
        // little-endian -> big-endian: flip the byte-order mark and swap the
        // multi-byte header fields that the MM branch reads big-endian.
        copy[0] = 'M';
        copy[1] = 'M';
        // version marker (offset 2..3): 0x2A little-endian -> big-endian
        std::swap(copy[2], copy[3]);
        // first IFD offset (offset 4..7): 4-byte, swap endianness
        std::swap(copy[4], copy[7]);
        std::swap(copy[5], copy[6]);
      }
      // If it already looked big-endian (MM), leave it as-is but still run it
      // through the pipeline a second time with its own state.

      run_pipeline(reinterpret_cast<const uint8_t *>(copy.data()), copy.size());
    }
  }

  return 0;
}