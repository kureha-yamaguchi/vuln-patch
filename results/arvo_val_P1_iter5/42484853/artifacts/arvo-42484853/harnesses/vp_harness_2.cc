#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// H2: strip-offset / strip-bytecount reader path.
//
// The reference harness feeds (data, size) straight to open_buffer() and then
// drives unpack()/dcraw_process(). LibRaw's DNG/TIFF path builds the strip
// offset/bytecount arrays from counts in the IFD entries; a mismatched count
// relative to ImageLength/RowsPerStrip overruns those arrays. To reach that
// site we must preserve the PoC's bytes-to-API mapping exactly: the raw buffer
// goes to open_buffer() unmodified, then we drive the same decode entries.
//
// We keep the reference mapping as the primary route (so the seeded PoC still
// triggers through this harness), and add exploration: we also exercise the
// TIFF/DNG-specific unpack path variations (unpack_thumb) and re-run the
// decode with different interpolation qualities, letting the fuzzer's
// mutations drive the strip count/offset fields through the reader.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same guard as reference harness).
  if (size > 15000000) {
    return 0;
  }
  if (size == 0) {
    return 0;
  }

  // --- Primary route: identical byte-to-API mapping as the reference harness.
  // Feed the raw buffer straight through open_buffer(); this is what makes the
  // recorded PoC a valid seed and takes the most direct path into the TIFF/DNG
  // IFD + strip-offset reader.
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // unpack() walks the strip offsets / bytecounts to read image data; this is
  // where TIFFFetchStripThing-style array indexing happens.
  result = lib_raw.unpack();

  // Explore the thumbnail path too: it also fetches strip/offset arrays for
  // embedded thumbnails and makes the same unchecked-count assumption.
  // Do not bail on its result; it is an additional route, not a gate.
  int thumb_result = lib_raw.unpack_thumb();
  (void)thumb_result;

  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // Drive the decode across the same interpolation modes the reference harness
  // uses, so downstream consumers of the strip-derived buffers are exercised.
  // (Reference harness iterates sizeof(options), which over-indexes the array
  //  into the same values repeatedly; we iterate the real count but cycle the
  //  same qualities to keep comparable coverage.)
  static const int options[] = {0, 1, 2, 3, 4, 11, 12};
  const int n = static_cast<int>(sizeof(options) / sizeof(options[0]));

  for (int i = 0; i < n; i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}