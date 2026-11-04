#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

// Harness for H3: exif_data_load_data on a plain EXIF/TIFF structure, with
// the fuzzer controlling the IFD0 offset dword (full 32-bit range), the IFD0
// entry count / next-IFD fields (payload), the byte order and, optionally, a
// JPEG APP1 wrapper whose 16-bit length field is fuzzer-chosen (ds = len - 2).
//
// New routes vs. the accepted set: the streaming loader (exif_loader_*),
// exif_data_new + explicit option toggling + exif_data_load_data directly,
// and exif_data_set_byte_order (exif_array_set_byte_order re-encoding).

static void dump_value(ExifEntry *entry, void *) {
  char buf[256];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

static void put32(unsigned char *p, uint32_t v, bool motorola) {
  if (motorola) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)(v);
  } else {
    p[0] = (unsigned char)(v);
    p[1] = (unsigned char)(v >> 8);
    p[2] = (unsigned char)(v >> 16);
    p[3] = (unsigned char)(v >> 24);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;

  static const unsigned char kExif[6] = {'E', 'x', 'i', 'f', 0, 0};

  std::vector<unsigned char> buf;
  uint8_t flags = 0;

  bool raw = (size >= 6 && memcmp(data, kExif, 6) == 0) || data[0] == 0xff;
  if (raw) {
    // Same byte mapping as the reference harness: recorded PoCs stay valid.
    buf.assign(data, data + size);
    flags = (uint8_t)(size & 0x7f);
  } else {
    // Build mode: [flags][off0..off3][len_hi][len_lo][payload...]
    if (size < 7) return 0;
    flags = data[0];
    bool mm = flags & 0x01;
    uint32_t ifd0 = (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
                    ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
    unsigned int app1_len = ((unsigned int)data[5] << 8) | data[6];
    const uint8_t *payload = data + 7;
    size_t plen = size - 7;

    if (flags & 0x20) {
      // JPEG SOI + APP1 with fuzzer-controlled length field.
      const unsigned char jpg[6] = {0xff, 0xd8, 0xff, 0xe1,
                                    (unsigned char)(app1_len >> 8),
                                    (unsigned char)(app1_len & 0xff)};
      buf.insert(buf.end(), jpg, jpg + 6);
    }
    buf.insert(buf.end(), kExif, kExif + 6);
    unsigned char tiff[8];
    tiff[0] = tiff[1] = mm ? 'M' : 'I';
    if (mm) { tiff[2] = 0x00; tiff[3] = 0x2a; }
    else    { tiff[2] = 0x2a; tiff[3] = 0x00; }
    put32(tiff + 4, ifd0, mm);
    buf.insert(buf.end(), tiff, tiff + 8);
    buf.insert(buf.end(), payload, payload + plen);
  }

  // Exact-size heap copy so ASan sees any read past the end.
  size_t n = buf.size();
  unsigned char *heap = (unsigned char *)malloc(n);
  if (!heap) return 0;
  memcpy(heap, buf.data(), n);

  // Route 1: streaming loader -> exif_loader_get_data -> exif_data_load_data.
  {
    ExifLoader *loader = exif_loader_new();
    if (loader) {
      exif_loader_write(loader, heap, (unsigned int)n);
      ExifData *ld = exif_loader_get_data(loader);
      if (ld) {
        exif_data_foreach_content(ld, data_func, NULL);
        exif_data_unref(ld);
      }
      exif_loader_unref(loader);
    }
  }

  // Route 2: exif_data_new + option toggles + direct exif_data_load_data.
  ExifData *ed = exif_data_new();
  if (ed) {
    if (flags & 0x02)
      exif_data_unset_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
    if (flags & 0x04)
      exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
    if (flags & 0x08)
      exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);

    exif_data_load_data(ed, heap, (unsigned int)n);

    exif_data_foreach_content(ed, data_func, NULL);

    if (flags & 0x10) {
      // Re-encode every entry in the opposite byte order
      // (exif_array_set_byte_order), then interpret values again.
      ExifByteOrder o = exif_data_get_byte_order(ed);
      exif_data_set_byte_order(ed, o == EXIF_BYTE_ORDER_INTEL
                                       ? EXIF_BYTE_ORDER_MOTOROLA
                                       : EXIF_BYTE_ORDER_INTEL);
      exif_data_foreach_content(ed, data_func, NULL);
    }

    unsigned char *out = NULL;
    unsigned int outsz = 0;
    exif_data_save_data(ed, &out, &outsz);
    if (out && outsz) {
      // Re-parse what the library itself produced.
      ExifData *ed2 = exif_data_new();
      if (ed2) {
        exif_data_load_data(ed2, out, outsz);
        exif_data_foreach_content(ed2, data_func, NULL);
        exif_data_unref(ed2);
      }
    }
    free(out);
    exif_data_unref(ed);
  }

  free(heap);
  return 0;
}