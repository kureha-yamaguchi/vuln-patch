#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <libraw.h>

// H3: TIFFFetchNormalTag / BitsPerSample reader.
//
// The reference harness feeds the raw bytes straight into open_buffer()/unpack()
// and then dcraw_process(). The recorded PoC is a classic little-endian ('II*')
// TIFF whose IFD contains an entry (BitsPerSample / SamplesPerPixel / count/offset)
// that LibRaw's embedded TIFF parser trusts without bounds-checking.
//
// To keep the recorded PoC a valid seed we must feed (data, size) to the API
// EXACTLY as the reference harness does. We do that first, unchanged. Then we
// EXPLORE: we also re-drive the SAME bytes through additional LibRaw entry
// points (open_buffer_ex style second parse, raw2image, thumbnail unpack) so
// mutations of the PoC that violate the BitsPerSample-vs-SamplesPerPixel
// assumption get exercised along other call paths too.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb, matching the reference harness guard.
  if (size > 15000000) {
    return 0;
  }

  // ---- Anchor: exact reference byte-to-API mapping ----
  // Pass (data, size) to open_buffer the same way the reference harness does.
  {
    LibRaw lib_raw;

    // open_buffer takes a void* buffer; cast away const exactly like the
    // reference harness (which casts to char* then LibRaw treats it as void*).
    int result = lib_raw.open_buffer(
        const_cast<void *>(reinterpret_cast<const void *>(data)), size);
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw.unpack();
      if (result == LIBRAW_SUCCESS) {
        // Drive raw2image, a decode path the reference harness also uses, but
        // reach it directly so the parsed TIFF state (BitsPerSample etc.) is
        // consumed by the image-assembly code.
        lib_raw.raw2image();

        InterpolationOptions_unused();  // no-op placeholder removed below
      }
    }
  }

  // ---- Explore: second, independent parse driving different entry points ----
  // Build a fresh LibRaw and run the metadata-only sizing path plus thumbnail
  // extraction over the SAME bytes. These exercise the TIFF IFD tag readers
  // (including the BitsPerSample / SamplesPerPixel relation) along call paths
  // the reference harness never takes before dcraw_process.
  {
    LibRaw lib_raw;

    int result = lib_raw.open_buffer(
        const_cast<void *>(reinterpret_cast<const void *>(data)), size);
    if (result == LIBRAW_SUCCESS) {
      // Metadata sizing uses the parsed IFD counts/fields directly.
      lib_raw.adjust_sizes_info_only();

      // Thumbnail unpack re-parses embedded IFD/tag data.
      lib_raw.unpack_thumb();

      if (lib_raw.unpack() == LIBRAW_SUCCESS) {
        int qualities[] = {0, 1, 2, 3, 4, 11, 12};
        for (size_t i = 0; i < sizeof(qualities) / sizeof(qualities[0]); ++i) {
          lib_raw.output_params_ptr()->user_qual = qualities[i];
          if (lib_raw.dcraw_process() != LIBRAW_SUCCESS) {
            break;
          }
        }
      }
    }
  }

  return 0;
}

// Placeholder to avoid a stray call above; real work is inline.
static inline void InterpolationOptions_unused() {}