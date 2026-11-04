/*  Big-endian ('MM') TIFF IFD parse route into LibRaw (H5).
    Anchors the recorded PoC by feeding (data,size) verbatim to the
    reference harness's call chain, and additionally drives the same
    bytes through a separately-constructed big-endian TIFF container
    and through sibling LibRaw entry points that no accepted harness
    exercises (open_file is avoided; we use open_buffer + unpack +
    raw2image + dcraw_make_mem_image, and additionally thumbnail path).
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// Build a big-endian ('MM' 0x00 0x2A) classic TIFF container, splicing
// fuzz bytes into the IFD count/offset fields so the fuzzer starts inside
// the big-endian dialect. Returns a heap buffer (caller frees).
static unsigned char *build_be_tiff(const uint8_t *data, size_t size,
                                    size_t *out_len) {
  // Payload region holds the raw fuzz bytes.
  size_t hdr = 8;
  size_t ifd_entries = 6;
  size_t ifd_size = 2 + ifd_entries * 12 + 4;
  size_t total = hdr + ifd_size + size + 64;
  unsigned char *buf = (unsigned char *)malloc(total);
  if (!buf) return nullptr;
  memset(buf, 0, total);

  size_t p = 0;
  // Big-endian header
  buf[p++] = 'M';
  buf[p++] = 'M';
  buf[p++] = 0x00;
  buf[p++] = 0x2A;
  // IFD offset = 8 (big-endian 32-bit)
  buf[p++] = 0x00;
  buf[p++] = 0x00;
  buf[p++] = 0x00;
  buf[p++] = 0x08;

  // helper lambdas (C++ ok)
  auto be16 = [&](unsigned char *d, uint16_t v) {
    d[0] = (v >> 8) & 0xff;
    d[1] = v & 0xff;
  };
  auto be32 = [&](unsigned char *d, uint32_t v) {
    d[0] = (v >> 24) & 0xff;
    d[1] = (v >> 16) & 0xff;
    d[2] = (v >> 8) & 0xff;
    d[3] = v & 0xff;
  };

  // Derive fuzzer-controlled count/offset fields from the input bytes.
  uint32_t fuzz_count = 0;
  uint32_t fuzz_off = 0;
  if (size >= 4) {
    fuzz_count = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                 ((uint32_t)data[2] << 8) | (uint32_t)data[3];
  }
  if (size >= 8) {
    fuzz_off = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
               ((uint32_t)data[6] << 8) | (uint32_t)data[7];
  }

  size_t ifd = p;
  be16(buf + ifd, (uint16_t)ifd_entries);
  size_t e = ifd + 2;

  auto entry = [&](uint16_t tag, uint16_t type, uint32_t count,
                   uint32_t value) {
    be16(buf + e, tag);
    be16(buf + e + 2, type);
    be32(buf + e + 4, count);
    be32(buf + e + 8, value);
    e += 12;
  };

  size_t payload_off = hdr + ifd_size;

  // ImageWidth (256), SHORT
  entry(256, 3, 1, 16);
  // ImageLength (257), SHORT
  entry(257, 3, 1, 16);
  // BitsPerSample (258) — fuzzer owns the count (H3-style sibling)
  entry(258, 3, fuzz_count, fuzz_off ? fuzz_off : (uint32_t)payload_off);
  // StripOffsets (273) — fuzzer owns the count (H2-style sibling)
  entry(273, 4, fuzz_count, (uint32_t)payload_off);
  // StripByteCounts (279) — fuzzer owns the count
  entry(279, 4, fuzz_count, fuzz_off);
  // ColorMap (320) — fuzzer owns the count (H4-style sibling)
  entry(320, 3, fuzz_count, (uint32_t)payload_off);

  // next IFD offset = 0
  be32(buf + e, 0);
  e += 4;

  // copy the raw fuzz payload at payload_off
  if (size) memcpy(buf + payload_off, data, size);

  *out_len = total;
  return buf;
}

static void run_pipeline(const char *buf, size_t len) {
  LibRaw lib_raw;
  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) return;

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) return;

  // Sibling route: build the full image array and a memory image,
  // entry points not used before the anchored dcraw_process call.
  lib_raw.raw2image();

  int err = 0;
  libraw_processed_image_t *img = lib_raw.dcraw_make_mem_image(&err);
  if (img) {
    lib_raw.dcraw_clear_mem(img);
  }

  // Also attempt the thumbnail decode path (sibling entry point).
  if (lib_raw.unpack_thumb() == LIBRAW_SUCCESS) {
    libraw_processed_image_t *th = lib_raw.dcraw_make_mem_thumb(&err);
    if (th) lib_raw.dcraw_clear_mem(th);
  }

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) return;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // --- NEW ROUTE FIRST: drive the same bytes through a big-endian
  //     TIFF container so the fuzzer explores the 'MM' IFD parse path. ---
  if (size >= 4) {
    size_t be_len = 0;
    unsigned char *be = build_be_tiff(data, size, &be_len);
    if (be) {
      run_pipeline(reinterpret_cast<const char *>(be), be_len);
      free(be);
    }
  }

  // --- ANCHOR: feed the recorded PoC bytes EXACTLY as the reference
  //     harness does, so the seed reproduces the known crash path. ---
  run_pipeline(reinterpret_cast<const char *>(data), size);

  return 0;
}