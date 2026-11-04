#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2: big-endian (MM) TIFF variant of the libraw TIFF-parse OOB read.
// The reference harness feeds (data,size) straight to open_buffer() and then
// drives unpack()/dcraw_process(). We keep that exact byte-to-API mapping so
// the recorded little-endian PoC still reaches the same decode path, and we
// ALSO build an MM-flavoured buffer from the same fuzz bytes so the big-endian
// branch of the IFD/strip/tile offset decode gets exercised.

static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len == 0) return;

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

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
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

  // 1) EXACT reference mapping: feed raw (data,size) to the API so the
  //    recorded PoC reaches the original decode path unchanged.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // 2) EXPLORE H2: big-endian MM TIFF. Rewrite only the 8-byte TIFF header
  //    into a big-endian ("MM\0*") form while leaving the rest of the fuzz
  //    bytes intact, so the big-endian IFD/offset decode branch is taken.
  //    The fuzzer owns the big-endian entry count / entry fields that follow.
  if (size >= 8) {
    try {
      std::string be(reinterpret_cast<const char *>(data), size);
      // Big-endian byte-order mark + version 42.
      be[0] = 'M';
      be[1] = 'M';
      be[2] = 0x00;
      be[3] = 0x2A;
      // Keep the next-IFD offset bytes as the fuzzer provides them (bytes 4..7)
      // but interpret them big-endian by leaving them in place; the parser now
      // reads them through the MM branch.
      run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}