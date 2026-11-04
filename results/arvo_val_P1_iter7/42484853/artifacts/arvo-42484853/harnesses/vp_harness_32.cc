/*  Harness variant H4: strip offset/count array reader (StripOffsets / StripByteCounts).

    Root cause under analysis: the TIFF reader (reached here via LibRaw's TIFF
    identify/unpack path) trusts count/offset fields from an IFD entry without
    validating that the referenced data stays inside the mapped file buffer,
    reading an array element past the end of allocated memory.

    This harness keeps the reference harness's byte-to-API mapping exactly:
    the PoC bytes are passed straight to open_buffer(data, size), unmodified,
    so the recorded PoC remains a valid crashing seed. It then diverges by
    driving the parsed TIFF state into LibRaw's raw unpack path (unpack) which
    walks StripOffsets/StripByteCounts arrays, exercising the strip array
    reader route rather than only the generic dcraw_process one.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's size gate so the PoC is fed identically.
  if (size > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  // ANCHOR: identical byte-to-API mapping as the reference harness.
  // The recorded PoC is a little-endian classic TIFF; open_buffer runs
  // identify() which parses the IFD and the StripOffsets/StripByteCounts tags.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // EXPLORE: drive the same parsed state through the raw unpack path.
  // unpack() walks the strip offset / strip byte-count arrays that were
  // read (with the file-controlled count) during identify. This is the
  // route into the StripOffsets handling region, distinct from the
  // reference harness's dcraw_process-centric option loop.
  //
  // We deliberately do NOT clamp or validate any field: the fuzzer owns
  // the IFD tag counts and offset values via the raw (data, size) bytes.
  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    // Even on unpack failure the strip array reads have already happened;
    // nothing more to do.
    return 0;
  }

  // Secondary exercise: pull geometry info only, which re-reads image
  // dimension derived sizes (the counts that index strip arrays) without
  // the heavy interpolation that led to the unrelated parse_rollei path.
  (void)lib_raw.adjust_sizes_info_only();

  return 0;
}