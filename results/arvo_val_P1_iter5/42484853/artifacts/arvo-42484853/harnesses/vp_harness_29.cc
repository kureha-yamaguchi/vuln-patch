/*  OSS-Fuzz harness variant H5: big-endian IFD parse path.
    Anchors on the reference harness byte-to-API mapping (open_buffer(data,size)),
    then additionally explores a big-endian ('MM') TIFF container built from the
    same fuzz bytes, driving the unchecked IFD count/offset read via the MM branch.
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

// Drive one raw buffer through the full decode pipeline, exactly the way the
// reference harness does: open_buffer -> unpack -> dcraw_process across modes.
static void drive(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR ----
  // Feed the raw fuzz bytes straight to open_buffer exactly like the reference
  // harness. This preserves the recorded PoC's byte-to-API mapping so the seed
  // reproduces the known little-endian crash immediately on the vulnerable build.
  drive(reinterpret_cast<const char *>(data), size);

  // ---- EXPLORE (H5: big-endian 'MM' classic TIFF IFD parse path) ----
  // Reuse the SAME fuzz bytes but splice them into a big-endian TIFF container.
  // The header forces LibRaw's parser into the MM (big-endian, byte-swapping)
  // branch, where the same unchecked IFD count/offset fields are read. We carve
  // the controlling fields (IFD offset, entry count) from the fuzz bytes and
  // hand the fuzzer the full range so it can drive this site out of bounds.
  if (size >= 16) {
    // Build: 'MM' 0x00 0x2A  <4-byte BE IFD offset>  then the remaining payload.
    // We place the fuzzed body right after the 8-byte header so the IFD offset
    // and all count/offset fields come from the fuzzer.
    std::string be;
    be.reserve(size + 8);
    be.push_back('M');
    be.push_back('M');
    be.push_back('\x00');
    be.push_back('\x2A');

    // Big-endian IFD offset: carve from the first 4 fuzz bytes but keep it
    // pointing somewhere inside our buffer so the parser actually reaches the
    // IFD entry loop. We derive a bounded-looking but fuzzer-controlled offset.
    uint32_t ifd_off = (static_cast<uint32_t>(data[0]) << 24) |
                       (static_cast<uint32_t>(data[1]) << 16) |
                       (static_cast<uint32_t>(data[2]) << 8) |
                       (static_cast<uint32_t>(data[3]));
    // Keep the IFD offset within the body region so parsing proceeds; let the
    // low bits vary so the fuzzer can steer which byte the IFD count reads from.
    uint32_t body_len = static_cast<uint32_t>(size);
    uint32_t off = 8 + (ifd_off % (body_len ? body_len : 1));
    be.push_back(static_cast<char>((off >> 24) & 0xFF));
    be.push_back(static_cast<char>((off >> 16) & 0xFF));
    be.push_back(static_cast<char>((off >> 8) & 0xFF));
    be.push_back(static_cast<char>(off & 0xFF));

    // Splice the raw fuzz bytes as the TIFF body (containing the IFD entries,
    // whose big-endian entry-count and per-entry count/offset fields the fuzzer
    // fully controls and are read without bound checks in the MM branch).
    be.append(reinterpret_cast<const char *>(data), size);

    drive(be.data(), be.size());
  }

  return 0;
}