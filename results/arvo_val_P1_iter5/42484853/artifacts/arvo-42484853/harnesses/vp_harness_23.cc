#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H5: big-endian IFD parse path.
//
// The recorded PoC is a little-endian ('II' 0x2A 0x00) classic TIFF that
// trips an unchecked count/offset read. This harness keeps the reference
// harness's exact byte-to-API mapping (feed (data,size) straight to
// open_buffer, then unpack, then dcraw_process over every interpolation
// mode) so the recorded PoC remains a valid, crashing seed.
//
// It then opens a NEW route: a second LibRaw instance is fed a big-endian
// ('MM' 0x00 0x2A) variant of the same bytes, produced by swapping the
// header byte-order mark and the 42 magic in place. This drives the same
// parsed state (same IFD structure, same count/offset fields) through the
// MM (big-endian) branch of the TIFF directory parser, where the identical
// unchecked-count assumption lives but byte-swapping is applied. The
// fuzzer's mutations of the PoC then explore the big-endian dialect
// directly.

static void run_decode(const uint8_t *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Exercise raw2image (a sibling entry point not driven by the loop below).
  lib_raw.raw2image();

  int options[] = {0 /*Linear*/, 1 /*Vng*/,  2 /*Ppg*/,       3 /*Ahd*/,
                   4 /*Dcb*/,    11 /*Dht*/, 12 /*AhdModified*/};

  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }

    int err = 0;
    libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
    if (img) {
      lib_raw.dcraw_clear_mem(img);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same guard as the reference harness).
  if (size > 15000000) {
    return 0;
  }

  // --- ANCHOR: feed the raw bytes exactly as the reference harness does. ---
  // This keeps the recorded little-endian PoC a valid crashing seed.
  run_decode(data, size);

  // --- EXPLORE H5: big-endian variant of the same container. ---
  // Build a byte-order-swapped copy. A classic TIFF header is:
  //   [0..1] byte order mark ("II" or "MM")
  //   [2..3] magic 42
  // The PoC starts with 49 49 2a 00  = 'I' 'I' 0x2a 0x00  (little-endian).
  // We rewrite the header to 'M' 'M' 0x00 0x2a (big-endian) so the parser
  // takes the MM branch, leaving the rest of the (fuzzer-owned) bytes to
  // supply the count/offset fields that the big-endian path trusts.
  if (size >= 8) {
    std::string be(reinterpret_cast<const char *>(data), size);

    // Force big-endian header bytes.
    be[0] = 'M';
    be[1] = 'M';
    be[2] = 0x00;
    be[3] = 0x2a;

    // The remaining header field [4..7] is the IFD offset. In a little-endian
    // container the PoC stored it little-endian; for the MM branch it must be
    // read big-endian. Byte-swap the 32-bit IFD offset so the directory is
    // still reachable and the fuzzer can drive the count fields it finds.
    unsigned char o0 = (unsigned char)be[4];
    unsigned char o1 = (unsigned char)be[5];
    unsigned char o2 = (unsigned char)be[6];
    unsigned char o3 = (unsigned char)be[7];
    be[4] = (char)o3;
    be[5] = (char)o2;
    be[6] = (char)o1;
    be[7] = (char)o0;

    run_decode(reinterpret_cast<const uint8_t *>(be.data()), be.size());
  }

  return 0;
}