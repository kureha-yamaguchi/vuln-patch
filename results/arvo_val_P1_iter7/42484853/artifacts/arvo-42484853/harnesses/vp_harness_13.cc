/*  Defensive variant-analysis harness (ARVO corpus) for LibRaw TIFF IFD parsing.
    Anchors on the reference harness byte-to-API mapping, then explores
    sibling call paths (big-endian / MM dialect reached via fuzzer mutation).
*/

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Input less than 15mb (same guard as the reference harness).
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR: identical byte-to-API mapping as the reference harness. ----
  // The PoC seed must be fed to open_buffer/unpack/dcraw_process verbatim so
  // that the recorded crash reproduces and the fuzzer explores from a valid
  // seed state. No prefix consumption, no re-encoding, no clamping.
  {
    LibRaw lib_raw;

    int result = lib_raw.open_buffer(
        const_cast<char*>(reinterpret_cast<const char*>(data)), size);
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw.unpack();
      if (result == LIBRAW_SUCCESS) {
        InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                          Dcb,    Dht, AhdModified};
        for (unsigned i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
          lib_raw.output_params_ptr()->user_qual =
              static_cast<int>(options[i]);
          result = lib_raw.dcraw_process();
          if (result != LIBRAW_SUCCESS) {
            break;
          }
        }
      }
    }
  }

  // ---- EXPLORE: steer the SAME fuzz bytes toward the big-endian (MM)
  // TIFF IFD parser (hypothesis H2). We splice a big-endian TIFF header
  // onto the fuzz-controlled payload so the fuzzer starts inside the MM
  // dialect, then drive the identical open/unpack/process path. The IFD
  // offset and per-entry count/type/value fields remain fuzzer-owned (in
  // big-endian order) so the unchecked count/offset read can be reached on
  // the byte-swapped branch. ----
  if (size >= 16) {
    // Build a container: fixed MM\0* header + big-endian IFD offset of 8,
    // then the fuzz bytes used verbatim as the IFD body (entry count, tag
    // entries, and trailing value data), all big-endian as the fuzzer
    // mutates them.
    std::string buf;
    buf.reserve(size + 8);
    buf.push_back('M');   // big-endian byte order mark
    buf.push_back('M');
    buf.push_back('\0');  // magic hi
    buf.push_back('\x2a'); // magic lo = 42 (classic TIFF)
    // Big-endian IFD offset = 8 (points right after this 8-byte header).
    buf.push_back('\0');
    buf.push_back('\0');
    buf.push_back('\0');
    buf.push_back('\x08');
    // Append the fuzz bytes as the directory region; the fuzzer owns the
    // entry count and every tag's type/count/value-offset in big-endian.
    buf.append(reinterpret_cast<const char*>(data), size);

    LibRaw lib_raw;
    int result = lib_raw.open_buffer(const_cast<char*>(buf.data()), buf.size());
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw.unpack();
      if (result == LIBRAW_SUCCESS) {
        lib_raw.output_params_ptr()->user_qual = static_cast<int>(Linear);
        lib_raw.dcraw_process();
      }
    }
  }

  return 0;
}