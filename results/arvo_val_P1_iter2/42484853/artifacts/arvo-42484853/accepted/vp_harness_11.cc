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

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char*>(reinterpret_cast<const char*>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // New route: query decoder info for the identified format (read-only).
  libraw_decoder_info_t dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  int dres = lib_raw.get_decoder_info(&dinfo);

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Re-query after unpack: decoder identity must not change across unpack.
  libraw_decoder_info_t dinfo2;
  memset(&dinfo2, 0, sizeof(dinfo2));
  int dres2 = lib_raw.get_decoder_info(&dinfo2);
  if (dres == LIBRAW_SUCCESS && dres2 == LIBRAW_SUCCESS) {
    if (dinfo.decoder_flags != dinfo2.decoder_flags) {
      fprintf(stderr, "[oracle:decoder_flags] decoder flags changed across unpack\n");
      std::abort();
    }
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  // Same iteration bound as the reference harness: sizeof(options) is the
  // byte size (28), not the element count (7).
  for (int i = 0; i < sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}