#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libraw.h>

// Little-endian store helpers.
static void put16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
  b[off + 0] = (uint8_t)(v & 0xff);
  b[off + 1] = (uint8_t)((v >> 8) & 0xff);
}
static void put32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  b[off + 0] = (uint8_t)(v & 0xff);
  b[off + 1] = (uint8_t)((v >> 8) & 0xff);
  b[off + 2] = (uint8_t)((v >> 16) & 0xff);
  b[off + 3] = (uint8_t)((v >> 24) & 0xff);
}

// IFD entry writer: tag, type, count, value/offset.
static void putEntry(std::vector<uint8_t>& b, size_t off,
                     uint16_t tag, uint16_t type, uint32_t count,
                     uint32_t value) {
  put16(b, off + 0, tag);
  put16(b, off + 2, type);
  put32(b, off + 4, count);
  put32(b, off + 8, value);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Need some controlling bytes carved from the fuzz input.
  if (size < 16) return 0;
  if (size > 15000000) return 0;

  // --- Carve the controlling fields (give libFuzzer the full range) ---
  // BitsPerSample count: the H3 root cause — code expects this == SamplesPerPixel
  // but trusts the file's count and indexes a per-sample array with it.
  uint32_t bps_count =
      (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

  // SamplesPerPixel value: deliberately kept small so bps_count > spp.
  uint16_t spp = (uint16_t)(data[4] | ((uint16_t)data[5] << 8));

  // ImageWidth / ImageLength drive the buffer sizing that BPS indexing abuses.
  uint16_t width  = (uint16_t)(data[6]  | ((uint16_t)data[7]  << 8));
  uint16_t height = (uint16_t)(data[8]  | ((uint16_t)data[9]  << 8));

  // BitsPerSample value/offset field — the fuzzer controls where the
  // per-sample values are (possibly) read from.
  uint32_t bps_value =
      (uint32_t)data[10] | ((uint32_t)data[11] << 8) |
      ((uint32_t)data[12] << 16) | ((uint32_t)data[13] << 24);

  // Photometric: keep it small-ish but fuzz-controlled.
  uint16_t photometric = (uint16_t)(data[14] & 0x0f);

  // --- Build a classic little-endian ('II*') TIFF container in-harness ---
  // Layout:
  //   [0..7]   header: II 2a 00, IFD offset = 8
  //   [8..]    IFD: entry count (u16), N * 12-byte entries, next-IFD offset u32
  //   trailer: fuzz payload (strip data + any out-of-line arrays)
  const uint16_t num_entries = 9;

  size_t ifd_off = 8;
  size_t entries_off = ifd_off + 2;
  size_t ifd_end = entries_off + (size_t)num_entries * 12 + 4;

  // Append remaining fuzz bytes as payload after the IFD.
  const uint8_t* payload = data;
  size_t payload_len = size;

  std::vector<uint8_t> tiff;
  tiff.resize(ifd_end + payload_len, 0);

  // Header.
  tiff[0] = 'I';
  tiff[1] = 'I';
  put16(tiff, 2, 42);        // classic TIFF magic
  put32(tiff, 4, (uint32_t)ifd_off);

  // IFD entry count.
  put16(tiff, ifd_off, num_entries);

  // Strip data starts right after the IFD; one strip pointing into payload.
  uint32_t strip_off = (uint32_t)ifd_end;
  uint32_t strip_bytes = (uint32_t)payload_len;

  // Type 3 = SHORT, Type 4 = LONG.
  size_t e = entries_off;
  putEntry(tiff, e, 256, 3, 1, width);                  e += 12; // ImageWidth
  putEntry(tiff, e, 257, 3, 1, height);                 e += 12; // ImageLength
  // BitsPerSample (258): count is the attacker-controlled field for H3.
  putEntry(tiff, e, 258, 3, bps_count, bps_value);      e += 12;
  putEntry(tiff, e, 259, 3, 1, 1);                      e += 12; // Compression=none
  putEntry(tiff, e, 262, 3, 1, photometric);            e += 12; // Photometric
  putEntry(tiff, e, 273, 4, 1, strip_off);              e += 12; // StripOffsets
  putEntry(tiff, e, 277, 3, 1, spp);                    e += 12; // SamplesPerPixel
  putEntry(tiff, e, 278, 4, 1, height);                 e += 12; // RowsPerStrip
  putEntry(tiff, e, 279, 4, 1, strip_bytes);            e += 12; // StripByteCounts

  put32(tiff, e, 0);  // next IFD = 0

  // Splice the raw fuzz payload after the IFD so that out-of-line array reads
  // (BitsPerSample values etc.) land in attacker-controlled bytes.
  if (payload_len)
    memcpy(&tiff[ifd_end], payload, payload_len);

  // --- Drive it through LibRaw via a route distinct from the reference ---
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      reinterpret_cast<const char*>(tiff.data()), tiff.size());
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    lib_raw.recycle();   // new route: exercise re-init/cleanup path
    return 0;
  }

  // Build the raw image buffer (touches width/height/bps-derived sizing).
  result = lib_raw.raw2image();
  if (result != LIBRAW_SUCCESS) {
    lib_raw.recycle();
    return 0;
  }

  result = lib_raw.dcraw_process();
  if (result != LIBRAW_SUCCESS) {
    lib_raw.recycle();
    return 0;
  }

  // New public entry point not in the covered set: materialise the processed
  // image. This drives the BitsPerSample/SamplesPerPixel-derived sizing into a
  // separate allocation+copy path.
  int errcode = 0;
  libraw_processed_image_t* img = lib_raw.dcraw_make_mem_image(&errcode);
  if (img) {
    // Light oracle: colors*bits must agree with the declared data size,
    // a relation any correct implementation must preserve.
    if (img->type == LIBRAW_IMAGE_BITMAP) {
      unsigned expect =
          (unsigned)img->width * (unsigned)img->height *
          (unsigned)img->colors * ((unsigned)img->bits / 8);
      if (img->data_size != expect) {
        fprintf(stderr,
                "[oracle:bps-size] processed image data_size=%u != "
                "w*h*colors*bytes=%u (w=%u h=%u c=%u bits=%u)\n",
                img->data_size, expect, img->width, img->height,
                img->colors, img->bits);
        std::abort();
      }
    }
    LibRaw::dcraw_clear_mem(img);
  }

  lib_raw.recycle();
  return 0;
}