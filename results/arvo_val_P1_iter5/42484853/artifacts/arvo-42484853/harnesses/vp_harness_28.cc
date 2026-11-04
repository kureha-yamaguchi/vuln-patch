#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H5: big-endian IFD parse path.
//
// The recorded PoC is a little-endian ('II*') classic TIFF that drives
// LibRaw's TIFF/makernote parser into a global-buffer-overflow on an
// unchecked count/offset field. This harness keeps the exact byte-to-API
// mapping of the reference harness for the PoC (so the seed still reproduces
// the known crash), but ALSO explores a NEW route: it synthesizes a
// big-endian ('MM' 0x00 0x2A) classic-TIFF container around a slice of the
// fuzz bytes and drives it through the same decode pipeline. This reaches
// the MM (byte-swapped) branch of the IFD-entry reader where the same
// unchecked count/offset assumption lives but is only reachable by the
// big-endian dialect.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // -------------------------------------------------------------------
  // Route 1 (NEW): big-endian classic TIFF container built in-harness.
  // Build the container BEFORE the anchored route so that on the fixed
  // build (where the PoC crash is gone) the fuzzer still explores here.
  //
  // We fabricate a minimal 'MM\0\x2A' header pointing at an IFD, then
  // splice the fuzz bytes into the IFD entry fields (the count/offset
  // fields the root cause blames). The fuzzer owns the byte-swapped
  // count/value fields so it can drive an out-of-bounds count.
  // -------------------------------------------------------------------
  {
    // 8-byte TIFF header + IFD. Only attempt if we have some bytes to
    // splice into the directory.
    if (size >= 16) {
      std::string be;
      be.reserve(size + 64);

      // Big-endian classic TIFF header.
      be.push_back('M');
      be.push_back('M');
      be.push_back((char)0x00);
      be.push_back((char)0x2A);
      // IFD offset = 8 (big-endian).
      be.push_back((char)0x00);
      be.push_back((char)0x00);
      be.push_back((char)0x00);
      be.push_back((char)0x08);

      // Number of directory entries: carved from the first 2 fuzz bytes.
      // Give the fuzzer the whole range (do NOT clamp) so it can declare
      // an entry count larger than the data actually backs.
      uint16_t nent = (uint16_t)((data[0] << 8) | data[1]);
      be.push_back((char)((nent >> 8) & 0xFF));
      be.push_back((char)(nent & 0xFF));

      // Append the remaining fuzz bytes as the raw IFD-entry region.
      // Each big-endian IFD entry is 12 bytes (tag/type/count/value-offset),
      // all byte-swapped; the fuzzer mutates these to produce bad counts
      // and offsets pointing outside the buffer.
      be.append(reinterpret_cast<const char *>(data + 2), size - 2);

      LibRaw lib_raw_be;
      int r = lib_raw_be.open_buffer(const_cast<char *>(be.data()), be.size());
      if (r == LIBRAW_SUCCESS) {
        r = lib_raw_be.unpack();
        if (r == LIBRAW_SUCCESS) {
          lib_raw_be.raw2image();
          lib_raw_be.adjust_sizes_info_only();
          lib_raw_be.dcraw_process();
          int errc = 0;
          libraw_processed_image_t *img =
              lib_raw_be.dcraw_make_mem_image(&errc);
          if (img) {
            lib_raw_be.dcraw_clear_mem(img);
          }
        }
      }
      // lib_raw_be destructs here, freeing what it owns.
    }
  }

  // -------------------------------------------------------------------
  // Route 2 (ANCHOR): exact reference byte-to-API mapping for the PoC.
  // The recorded PoC crashes here; the fuzzer is seeded with it.
  // -------------------------------------------------------------------
  {
    LibRaw lib_raw;

    int result = lib_raw.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(data)), size);
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }

    result = lib_raw.unpack();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }

    int options[] = {0, 1, 2, 3, 4, 11, 12};
    for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
      lib_raw.output_params_ptr()->user_qual = options[i];
      result = lib_raw.dcraw_process();
      if (result != LIBRAW_SUCCESS) {
        return 0;
      }
    }
  }

  return 0;
}