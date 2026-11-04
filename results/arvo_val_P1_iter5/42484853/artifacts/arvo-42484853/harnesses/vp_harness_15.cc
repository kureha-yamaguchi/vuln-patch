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

// H3: BitsPerSample / TIFFFetchNormalTag reader.
//
// Feed the raw fuzz bytes to open_buffer EXACTLY as the reference harness does
// (classic little-endian TIFF, no re-encoding, no prefix) so the recorded PoC
// stays valid and reaches the known unchecked count/offset read. Then EXPLORE
// around that anchor by driving the same parsed state through additional public
// entry points the existing harnesses do not use on this path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // Same byte-to-API mapping as the reference harness: raw buffer, no prefix.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- Exploration: new routes through public API not used by the anchored
  // reference path, driven on the same parsed (BitsPerSample / SamplesPerPixel)
  // state before the generic dcraw_process loop. These exercise the metadata
  // and sizing paths that trust the per-sample/count fields. ----

  // unpack_thumb: separate decode entry that re-reads IFD count/offset fields.
  lib_raw.unpack_thumb();

  // raw2image + sizing: converts the parsed raw/sample layout into an image,
  // indexing with SamplesPerPixel / BitsPerSample-derived counts.
  lib_raw.raw2image();
  lib_raw.adjust_sizes_info_only();

  // Metamorphic / consistency oracle: colors reported by the decoder must be
  // within the dimensions of the per-sample arrays libraw allocates. A crafted
  // BitsPerSample/SamplesPerPixel mismatch violating this is a sibling bug the
  // sanitizer would not otherwise flag as a logic error.
  {
    int colors = lib_raw.imgdata.idata.colors;
    if (colors < 0 || colors > 4) {
      fprintf(stderr,
              "[oracle:colors] decoded colors=%d out of valid range [0,4]\n",
              colors);
      std::abort();
    }
  }

  // ---- Anchor: the generic process loop that reaches the known read. ----
  InterpolationOptions options[] = {Linear, Vng,  Ppg,        Ahd,
                                    Dcb,    Dht,  AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}