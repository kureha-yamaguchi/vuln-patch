#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

// H5: big-endian IFD parse path.
//
// The reference harness feeds (data, size) straight to open_buffer and then
// drives unpack/dcraw_process. We keep that exact byte-to-API mapping for the
// PoC, but we ALSO synthesize a big-endian ('MM' 0x00 0x2A) TIFF container from
// the fuzz bytes and drive the SAME decode pipeline through it. This forces the
// MM (byte-swapped) branch of the TIFF IFD parser to read file-supplied
// count/offset fields, exercising the same unchecked-count assumption on the
// big-endian path rather than the little-endian 'II*' path of the PoC.

static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len == 0 || len > 15000000) {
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

  // Exercise a sibling entry point not driven generically by the reference
  // harness: raw2image materialises the strip/sample data the IFD counts
  // describe, following the parsed (possibly big-endian) directory state.
  lib_raw.raw2image();

  lib_raw.output_params_ptr()->user_qual = 0; // Linear
  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // dcraw_make_mem_image to walk the emission path over the decoded image.
  int errc = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&errc);
  if (img) {
    lib_raw.dcraw_clear_mem(img);
  }
}

// Build a big-endian ('MM' 0x00 0x2A) classic TIFF container whose IFD count
// and entry count/offset fields come from the fuzz bytes. This puts the library
// into the MM byte-order branch before it ever reads an unchecked count.
static std::string build_be_tiff(const uint8_t *data, size_t size) {
  std::string out;
  // TIFF big-endian header: 'MM' 0x00 0x2A, then 4-byte IFD offset (= 8).
  out.push_back('M');
  out.push_back('M');
  out.push_back((char)0x00);
  out.push_back((char)0x2A);
  // IFD offset = 8 (big-endian).
  out.push_back((char)0x00);
  out.push_back((char)0x00);
  out.push_back((char)0x00);
  out.push_back((char)0x08);

  // The rest of the fuzz input becomes the IFD and payload, interpreted
  // big-endian by the parser. We hand the raw fuzz bytes verbatim so the
  // fuzzer owns every count/offset field (number of IFD entries, each tag's
  // type/count/value-offset), letting it drive oversized counts into the
  // big-endian reader without clamping.
  out.append(reinterpret_cast<const char *>(data), size);
  return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // ANCHOR: feed the raw fuzz bytes (the PoC) to the decode API exactly as the
  // reference harness does, so the seeded PoC still reaches its site.
  run_pipeline(data, size);

  // EXPLORE: big-endian 'MM' container built from the same fuzz bytes, driving
  // the byte-swapped IFD parse path through the same pipeline.
  if (size >= 4) {
    std::string be = build_be_tiff(data, size);
    run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
  }

  return 0;
}