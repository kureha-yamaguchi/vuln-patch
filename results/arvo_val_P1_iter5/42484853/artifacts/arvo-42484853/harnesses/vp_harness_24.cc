#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H5: big-endian IFD parse path.
//
// The recorded PoC is a little-endian ('II*') classic TIFF.  The reference
// harness feeds (data, size) straight into open_buffer() then drives unpack()
// and dcraw_process().  We keep that exact byte-to-API mapping for the PoC so
// the seed still reproduces the known crash on the vulnerable build, and we
// ALSO explore the big-endian ('MM') dialect of the same parser by building a
// 'MM' container in the harness and running the full decode pipeline on it
// first.  A new LibRaw instance is used for the explore pass so that the
// anchored PoC pass is byte-identical to the reference harness.

static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000)
    return;

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS)
    return;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS)
    return;

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS)
      break;
  }
}

// Convert a little-endian classic TIFF buffer into a big-endian one in place
// (header magic + byte-swap of IFD structure).  We don't fully re-encode the
// file; instead we build a fresh 'MM' header and let the fuzzer's mutations
// supply byte-swapped count/offset fields.  The point is to drive the MM
// branch of the IFD parser with fuzzer-controlled (byte-swapped) count/offset
// values so the same unchecked-count read is reachable in big-endian code.
static void explore_big_endian(const uint8_t *data, size_t size) {
  if (size < 16)
    return;

  // Build a big-endian classic TIFF container from the fuzz bytes.
  // Header: 'MM' 0x00 0x2A  <4-byte big-endian IFD offset>
  // We place the IFD immediately after the 8-byte header.
  std::string be;
  be.reserve(size + 8);

  be.push_back('M');
  be.push_back('M');
  be.push_back((char)0x00);
  be.push_back((char)0x2A);

  // IFD offset = 8 (big-endian).
  be.push_back((char)0x00);
  be.push_back((char)0x00);
  be.push_back((char)0x00);
  be.push_back((char)0x08);

  // Splice the fuzz bytes in as the IFD body.  The fuzzer owns everything
  // after the fixed header: entry count, per-entry tag/type/count/value.
  // These are read big-endian (byte-swapped) in the MM branch, so the fuzzer
  // directly controls the (swapped) count/offset fields that the vulnerable
  // code indexes with.  Skip any leading header-looking bytes from the input
  // so mutated PoCs still land their payload in the IFD region.
  size_t off = 0;
  if (size >= 8 &&
      ((data[0] == 'I' && data[1] == 'I') ||
       (data[0] == 'M' && data[1] == 'M'))) {
    off = 8;  // drop the original header, keep the IFD-ish remainder
  }

  be.append(reinterpret_cast<const char *>(data + off), size - off);

  run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // 1) EXPLORE: drive the same bytes through the big-endian ('MM') IFD parser.
  //    This runs the full decode pipeline so that on the FIXED build the whole
  //    harness still executes and the fuzzer explores the MM dialect.
  explore_big_endian(data, size);

  // 2) ANCHOR: feed (data, size) to the API exactly as the reference harness
  //    does, so the recorded little-endian PoC reproduces the known crash on
  //    the vulnerable build.
  run_pipeline(data, size);

  return 0;
}