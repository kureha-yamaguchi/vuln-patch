#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <string>
#include <libraw.h>

// The root cause of the original crash lives in the reference
// LLVMFuzzerTestOneInput itself: it loops `i < sizeof(options)` over an
// array of only 7 ints, reading past the end of the `options` buffer.
// A sibling bug is any other place that drives the same parsed LibRaw
// state through an index/option array whose bounds assumption can be
// violated, or any post-unpack processing path that trusts an
// out-of-range user_qual / option value.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size guard so the PoC maps identically.
  if (size > 15000000) {
    return 0;
  }

  // The last byte (if present) chooses which sibling exploration path to
  // take; the fuzzer mutates it, but the recorded PoC's leading bytes are
  // passed untouched to open_buffer exactly as the reference harness did.
  uint8_t selector = (size > 0) ? data[size - 1] : 0;

  LibRaw lib_raw;

  // SAME bytes-to-API mapping as the reference harness: raw (data,size)
  // handed straight to open_buffer, no length prefix, no re-encoding.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};
  const size_t kNumOptions = sizeof(options) / sizeof(options[0]);

  switch (selector % 4) {
    case 0: {
      // Anchor path: drive dcraw_process through each interpolation mode.
      // Correctly bounded (the whole point: the *fix* must bound this),
      // so this reaches the same processing call graph the PoC did.
      for (size_t i = 0; i < kNumOptions; i++) {
        lib_raw.output_params_ptr()->user_qual =
            static_cast<int>(options[i]);
        result = lib_raw.dcraw_process();
        if (result != LIBRAW_SUCCESS) {
          break;
        }
      }
      break;
    }

    case 1: {
      // Sibling: feed user_qual values the library may not clamp.
      // The same root-cause family — trusting an out-of-range option
      // index into interpolation dispatch. Derive the value from the
      // fuzzed bytes so mutations explore the whole integer range.
      int q = 0;
      if (size >= 4) {
        q = static_cast<int>(data[0]) | (static_cast<int>(data[1]) << 8);
      }
      lib_raw.output_params_ptr()->user_qual = q;
      lib_raw.dcraw_process();
      break;
    }

    case 2: {
      // Sibling: re-entrant use. Process once at a valid quality, then
      // again at a mutated quality, exercising state carried across the
      // same processing call graph.
      lib_raw.output_params_ptr()->user_qual = Linear;
      if (lib_raw.dcraw_process() == LIBRAW_SUCCESS) {
        lib_raw.output_params_ptr()->user_qual =
            static_cast<int>(selector);
        lib_raw.dcraw_process();
      }
      break;
    }

    case 3: {
      // Sibling: alternate post-unpack entry points that consume the same
      // parsed raw state, plus memory-image emission.
      lib_raw.output_params_ptr()->user_qual =
          static_cast<int>(options[selector % kNumOptions]);
      lib_raw.output_params_ptr()->half_size =
          (selector & 0x40) ? 1 : 0;
      lib_raw.output_params_ptr()->four_color_rgb =
          (selector & 0x20) ? 1 : 0;
      if (lib_raw.dcraw_process() == LIBRAW_SUCCESS) {
        int errcode = 0;
        libraw_processed_image_t *img =
            lib_raw.dcraw_make_mem_image(&errcode);
        if (img) {
          LibRaw::dcraw_clear_mem(img);
        }
        libraw_processed_image_t *th =
            lib_raw.dcraw_make_mem_thumb(&errcode);
        if (th) {
          LibRaw::dcraw_clear_mem(th);
        }
      }
      break;
    }
  }

  lib_raw.recycle();
  return 0;
}