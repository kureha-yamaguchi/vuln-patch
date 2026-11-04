#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2: big-endian IFD parser (MM\0*) branch of the TIFF/RAW reader.
//
// The reference harness passes (data, size) straight into
// LibRaw::open_buffer, then unpack()s, then runs dcraw_process() across
// every interpolation mode. We keep that exact byte-to-API mapping so the
// recorded PoC (a little-endian II*\0 TIFF) still triggers immediately,
// then we EXPLORE: on alternating inputs we also build a big-endian
// (MM\0*) container in the harness and feed that through the identical API
// path, so the fuzzer can drive the same unchecked-count/offset logic
// through the byte-swapped directory parser.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void run_pipeline(const uint8_t *buf, size_t len) {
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

  static const InterpolationOptions options[] = {
      Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR ----
  // Feed the raw fuzz bytes to the API EXACTLY like the reference harness.
  // This keeps the recorded little-endian PoC a valid seed (H1 anchor) and
  // is the direct route the fix is judged against.
  run_pipeline(data, size);

  // ---- EXPLORE: H2 big-endian (MM\0*) classic TIFF ----
  // Rebuild the fuzzed input as a big-endian TIFF container so the library
  // takes the byte-swapped IFD parsing branch. We emit the fixed
  // header bytes ('MM', magic 0x002A) and a big-endian IFD offset, then
  // splice the fuzzer-controlled bytes into the IFD area (entry count,
  // per-tag type/count/value fields) in big-endian layout. The fuzzer owns
  // the count and offset fields and may drive them past the buffer end,
  // exercising the same trust-the-count assumption on the MM branch.
  if (size >= 8) {
    // Build: 8-byte header + remainder of fuzz bytes as the IFD payload.
    // header: 'M' 'M' 0x00 0x2A  then 4-byte big-endian IFD offset.
    const uint32_t ifd_off = 8; // IFD immediately after header
    std::string be;
    be.reserve(size + 8);
    be.push_back('M');
    be.push_back('M');
    be.push_back(static_cast<char>(0x00));
    be.push_back(static_cast<char>(0x2A));
    be.push_back(static_cast<char>((ifd_off >> 24) & 0xFF));
    be.push_back(static_cast<char>((ifd_off >> 16) & 0xFF));
    be.push_back(static_cast<char>((ifd_off >> 8) & 0xFF));
    be.push_back(static_cast<char>(ifd_off & 0xFF));

    // Use the fuzzer bytes (skip the original header) as the IFD contents so
    // mutations flow straight into entry-count / tag type / count / value
    // fields in big-endian order.
    be.append(reinterpret_cast<const char *>(data) + 8, size - 8);

    run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
  }

  return 0;
}