#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- New route 1: size-only path on a separate instance ----
  {
    LibRaw probe;
    if (probe.open_buffer(
            const_cast<char*>(reinterpret_cast<const char*>(data)), size) ==
        LIBRAW_SUCCESS) {
      probe.adjust_sizes_info_only();
      (void)probe.error_count();
      probe.recycle();
    }
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // ---- New route 2: decoder introspection + explicit raw2image / free ----
  libraw_decoder_info_t di;
  memset(&di, 0, sizeof(di));
  if (lib_raw.get_decoder_info(&di) == LIBRAW_SUCCESS) {
    const char* fn = lib_raw.unpack_function_name();
    if (fn) (void)strlen(fn);
  }

  if (lib_raw.raw2image() == LIBRAW_SUCCESS) {
    if (lib_raw.imgdata.image) {
      // Touch first and last pixel of the image buffer as sized by sizes.
      unsigned w = lib_raw.imgdata.sizes.iwidth;
      unsigned h = lib_raw.imgdata.sizes.iheight;
      if (w && h) {
        volatile unsigned short a = lib_raw.imgdata.image[0][0];
        volatile unsigned short b =
            lib_raw.imgdata.image[(size_t)w * h - 1][0];
        (void)a;
        (void)b;
      }
    }
    lib_raw.free_image();
  }

  // ---- Anchored path: same processing loop as the reference harness ----
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (int i = 0; i < sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}