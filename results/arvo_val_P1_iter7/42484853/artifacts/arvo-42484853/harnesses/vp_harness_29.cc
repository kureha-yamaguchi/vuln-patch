/*  H4: strip offset/count array reader route via LibRaw TIFF parsing.
    Feeds (data,size) to open_buffer exactly like the reference harness,
    then drives the parsed state through thumbnail/strip paths not covered
    by the accepted set (unpack_thumb, raw2image), exercising the
    StripOffsets/StripByteCounts array readers.
*/
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb, same guard as reference harness.
  if (size > 15000000) {
    return 0;
  }
  if (size < 8) {
    return 0;
  }

  LibRaw lib_raw;

  // SAME byte-to-API mapping as the reference harness: pass (data, size)
  // straight into open_buffer. This keeps the recorded PoC valid as a seed
  // so the TIFF/IFD parser takes the same classic-little-endian branch and
  // reaches the StripOffsets/StripByteCounts tag handling.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE #1: thumbnail path. unpack_thumb walks the thumbnail IFD and
  // reads strip/tile offset+count arrays via a distinct code path from the
  // main unpack(), exercising the same trust-the-count-without-bound
  // assumption on StripOffsets/StripByteCounts.
  int thumb_result = lib_raw.unpack_thumb();
  (void)thumb_result;

  // NEW ROUTE #2: main image unpack, then raw2image, which indexes the
  // strip-organized raw data arrays derived from image dimensions and the
  // per-tag strip counts read out of the file.
  result = lib_raw.unpack();
  if (result == LIBRAW_SUCCESS) {
    // raw2image is NOT in the accepted-harness call list; it copies the
    // unpacked strip data using sizes derived from the TIFF strip tags.
    int r2i = lib_raw.raw2image();
    (void)r2i;

    // Also touch adjust_sizes consumers via a single interpolation pass so
    // the strip-derived geometry is actually consumed downstream.
    lib_raw.output_params_ptr()->user_qual = 0; // Linear
    int proc = lib_raw.dcraw_process();
    (void)proc;

    lib_raw.free_image();
  }

  return 0;
}