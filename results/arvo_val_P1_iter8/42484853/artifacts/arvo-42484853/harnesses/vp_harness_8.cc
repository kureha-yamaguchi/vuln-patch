/*  Based on libraw_fuzzer.cc
    Harness H2: exercise the MM (big-endian) decode branch in addition to
    feeding the raw input bytes to the decoder exactly as the reference
    harness does, so the recorded little-endian PoC still triggers.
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

// Run the full reference decode pipeline on a buffer, exactly as the
// reference harness does (same byte-to-API mapping).
static void RunPipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000) {
    return;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // --- ANCHOR ---------------------------------------------------------
  // Feed the raw bytes to the decoder exactly as the reference harness
  // does. This keeps the recorded little-endian "II*" PoC a valid seed
  // that reproduces the original crash with no re-encoding.
  RunPipeline(data, size);

  // --- EXPLORE (H2): big-endian "MM" TIFF dialect ---------------------
  // Build a big-endian TIFF container in the harness and splice the fuzz
  // bytes into the IFD area so the parser takes the MM byte-swapping
  // branch. The fuzzer owns the big-endian entry count / entry fields,
  // which are the controlling count/offset values for this root cause.
  if (size >= 8) {
    std::string mm;
    mm.reserve(size + 8);

    // Big-endian TIFF magic + version: 'MM' 0x00 0x2A
    mm.push_back('M');
    mm.push_back('M');
    mm.push_back('\x00');
    mm.push_back('\x2A');

    // Big-endian 4-byte offset to the first IFD = 8 (immediately follows
    // this 8-byte header), so the fuzz bytes become the IFD content:
    // entry count (2 bytes, big-endian) then 12-byte entries, with the
    // count and per-entry value-count/offset fields fully fuzzer owned.
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x08');

    // Append the fuzz payload, skipping its original 8-byte header so the
    // first fuzz bytes land on the IFD entry count. If the payload is
    // exactly 8 bytes there is nothing to append, which is fine.
    if (size > 8) {
      mm.append(reinterpret_cast<const char *>(data) + 8, size - 8);
    }

    RunPipeline(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
  }

  return 0;
}