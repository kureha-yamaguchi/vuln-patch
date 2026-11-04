#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2: drive the libraw TIFF/RAW decode path with the PoC bytes fed EXACTLY
// as the reference harness does (open_buffer(data,size) with no re-encoding),
// then explore the big-endian (MM) dialect by also submitting a byte-swapped
// variant built in-memory, so the fuzzer starts inside the MM decode branch.

static int run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000) {
    return 0;
  }

  LibRaw lib_raw;

  int result;
  try {
    result = lib_raw.open_buffer(
        const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  } catch (...) {
    return 0;
  }
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  try {
    result = lib_raw.unpack();
  } catch (...) {
    return 0;
  }
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  static const int options[] = {0, 1, 2, 3, 4, 11, 12};
  const int n_options = static_cast<int>(sizeof(options) / sizeof(options[0]));

  for (int i = 0; i < n_options; i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    try {
      result = lib_raw.dcraw_process();
    } catch (...) {
      return 0;
    }
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR: feed the PoC bytes to the API exactly as the reference does.
  run_pipeline(data, size);

  // ---- EXPLORE H2: big-endian (MM) dialect.
  // If the input looks like a little-endian TIFF ("II*\0"), produce a
  // byte-order-swapped big-endian header so the parser takes the MM branch,
  // leaving the fuzzer in control of the count/offset fields that drive the
  // unchecked 4-byte reads. We only rewrite the fixed header bytes; the rest
  // of the payload (the IFD data the fuzzer mutates) is spliced in verbatim.
  if (size >= 8) {
    bool is_le_tiff = (data[0] == 0x49 && data[1] == 0x49 &&
                       data[2] == 0x2a && data[3] == 0x00);
    bool is_be_tiff = (data[0] == 0x4d && data[1] == 0x4d &&
                       data[2] == 0x00 && data[3] == 0x2a);

    if (is_le_tiff || is_be_tiff) {
      std::string mm;
      mm.resize(size);
      memcpy(&mm[0], data, size);

      // Force big-endian magic.
      mm[0] = 0x4d; // 'M'
      mm[1] = 0x4d; // 'M'
      mm[2] = 0x00;
      mm[3] = 0x2a;

      if (is_le_tiff) {
        // The IFD offset at bytes 4..7 was little-endian; swap to big-endian
        // so the MM parser resolves the same offset into the buffer.
        unsigned char b4 = data[4], b5 = data[5], b6 = data[6], b7 = data[7];
        mm[4] = b7;
        mm[5] = b6;
        mm[6] = b5;
        mm[7] = b4;
      }

      run_pipeline(reinterpret_cast<const uint8_t *>(mm.data()), mm.size());
    }
  }

  // ---- EXPLORE H2 (free-form): also synthesize a minimal MM container whose
  // IFD entry-count and first-entry fields come straight from the fuzz bytes,
  // so the MM entry-count loop sees unvalidated values without needing the
  // PoC to already be a TIFF. Keep the fixed magic/version/offset; fuzzer owns
  // everything after.
  if (size >= 2) {
    std::string t;
    // Big-endian magic + version.
    t.push_back((char)0x4d);
    t.push_back((char)0x4d);
    t.push_back((char)0x00);
    t.push_back((char)0x2a);
    // Big-endian IFD offset = 8 (immediately follows header).
    t.push_back((char)0x00);
    t.push_back((char)0x00);
    t.push_back((char)0x00);
    t.push_back((char)0x08);
    // Append fuzz bytes as the IFD area (entry count + entries, big-endian).
    t.append(reinterpret_cast<const char *>(data), size);

    run_pipeline(reinterpret_cast<const uint8_t *>(t.data()), t.size());
  }

  return 0;
}