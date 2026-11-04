/*  Harness for H2: big-endian MM TIFF decode path in LibRaw.
    Keeps the reference harness's byte-to-API mapping for the primary pass
    (raw (data,size) -> open_buffer), then explores the MM branch.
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

// Run the full decode pipeline on a buffer exactly the way the reference
// harness does. Buffer memory must stay alive for the duration of the call.
static void run_pipeline(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};
  const int n = sizeof(options) / sizeof(options[0]);

  for (int i = 0; i < n; i++) {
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

  // --- Primary pass: identical byte-to-API mapping as the reference harness.
  // This keeps the recorded PoC (II*\0 little-endian TIFF) a valid crashing
  // seed: the raw bytes go straight into open_buffer with no re-encoding.
  try {
    run_pipeline(reinterpret_cast<const char *>(data), size);
  } catch (...) {
    return 0;
  }

  // --- Exploration pass (H2): drive the SAME parsed state through the
  // big-endian (MM) decode branch. We copy the input and, if it begins with
  // a TIFF-style byte-order mark, flip it to the opposite endianness so the
  // byte-swapping branch of the IFD parser is exercised. The fuzzer owns the
  // entry-count / per-tag count / offset fields that follow; we do not clamp
  // them, so an oversized count read through the MM path can overrun just as
  // the little-endian path does.
  if (size >= 4) {
    std::string mm(reinterpret_cast<const char *>(data), size);

    const unsigned char b0 = static_cast<unsigned char>(mm[0]);
    const unsigned char b1 = static_cast<unsigned char>(mm[1]);

    bool is_tiff_like = false;
    if ((b0 == 0x49 && b1 == 0x49) || (b0 == 0x4D && b1 == 0x4D)) {
      is_tiff_like = true;
    }

    if (is_tiff_like) {
      // Force the big-endian MM path: set magic to "MM" and encode the
      // version word (0x002A) as big-endian. Leave everything after the
      // 4-byte header exactly as the fuzzer produced it, but byte-swap the
      // next-IFD offset (bytes 4..7) and, if present, the IFD entry-count
      // word so the MM decoder sees meaningful fuzzer-controlled values.
      mm[0] = 0x4D;  // 'M'
      mm[1] = 0x4D;  // 'M'
      mm[2] = 0x00;
      mm[3] = 0x2A;

      // Byte-swap the 4-byte IFD offset (little->big) if it still looks
      // little-endian-ordered. We swap unconditionally so the MM reader
      // follows an offset derived from the same fuzz bytes.
      if (size >= 8) {
        unsigned char o0 = static_cast<unsigned char>(mm[4]);
        unsigned char o1 = static_cast<unsigned char>(mm[5]);
        unsigned char o2 = static_cast<unsigned char>(mm[6]);
        unsigned char o3 = static_cast<unsigned char>(mm[7]);
        mm[4] = static_cast<char>(o3);
        mm[5] = static_cast<char>(o2);
        mm[6] = static_cast<char>(o1);
        mm[7] = static_cast<char>(o0);
      }

      try {
        run_pipeline(mm.data(), mm.size());
      } catch (...) {
        return 0;
      }
    }
  }

  return 0;
}