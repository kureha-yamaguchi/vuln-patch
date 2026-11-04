#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

// Little helpers to emit TIFF fields in Intel order (outer container).
static void put16le(unsigned char *p, unsigned int v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32le(unsigned char *p, unsigned int v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

// Stringify every maker-note entry (drives mnote_*_entry_get_value,
// e.g. mnote_pentax_entry_get_value for the Pentax dialect).
static void mnote_walk(ExifData *ed) {
  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    (void)exif_mnote_data_get_id(mn, i);
    (void)exif_mnote_data_get_name(mn, i);
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

static void dump_value(ExifEntry *entry, void *) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

// Build an Exif/TIFF container whose EXIF IFD carries a Pentax ("AOC\0")
// MakerNote; the maker-note directory (count + entries + trailing data)
// comes straight from the fuzz bytes.
static void pentax_route(const uint8_t *data, size_t size) {
  if (size < 3) return;
  const uint8_t ctl = data[0];
  const uint8_t *payload = data + 1;
  size_t plen = size - 1;
  if (plen > 4096) plen = 4096;

  // Maker note: "AOC\0" + [II|MM|raw 2 bytes] + fuzz (count + entries + data)
  size_t mn_hdr = 6;
  size_t mn_len = mn_hdr + plen;

  const size_t exif_hdr = 6;
  const size_t tiff_ifd0 = 8;
  const size_t tiff_exififd = 26;
  const size_t tiff_mnote = 44;
  size_t total = exif_hdr + tiff_mnote + mn_len;

  unsigned char *buf = (unsigned char *)calloc(1, total);
  if (!buf) return;
  memcpy(buf, "Exif\0\0", 6);
  unsigned char *t = buf + exif_hdr;
  t[0] = 'I'; t[1] = 'I';
  put16le(t + 2, 0x002a);
  put32le(t + 4, (unsigned int)tiff_ifd0);
  // IFD0: one entry -> ExifIfdPointer
  put16le(t + 8, 1);
  put16le(t + 10, 0x8769);
  put16le(t + 12, 4);           // LONG
  put32le(t + 14, 1);
  put32le(t + 18, (unsigned int)tiff_exififd);
  put32le(t + 22, 0);
  // EXIF IFD: one entry -> MakerNote
  put16le(t + 26, 1);
  put16le(t + 28, 0x927c);
  put16le(t + 30, 7);           // UNDEFINED
  put32le(t + 32, (unsigned int)mn_len);
  put32le(t + 36, (unsigned int)tiff_mnote);
  put32le(t + 40, 0);
  // Maker note
  unsigned char *m = t + tiff_mnote;
  memcpy(m, "AOC\0", 4);
  switch (ctl & 3) {
    case 0: m[4] = 'I'; m[5] = 'I'; break;
    case 1: m[4] = 'M'; m[5] = 'M'; break;
    default:  // pentaxV2-ish: let the fuzzer own these bytes
      m[4] = payload[0];
      m[5] = plen > 1 ? payload[1] : 0;
      break;
  }
  memcpy(m + mn_hdr, payload, plen);

  ExifMem *mem = exif_mem_new_default();
  if (!mem) { free(buf); return; }
  ExifData *ed = exif_data_new_mem(mem);
  if (ed) {
    if (ctl & 4)
      exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
    exif_data_load_data(ed, buf, (unsigned int)total);
    mnote_walk(ed);
    exif_data_foreach_content(ed, data_func, NULL);
    // Swap byte order: drives exif_array_set_byte_order over the
    // maker-note entries, then stringify again in the new order.
    ExifByteOrder o = exif_data_get_byte_order(ed);
    exif_data_set_byte_order(ed, o == EXIF_BYTE_ORDER_INTEL
                                     ? EXIF_BYTE_ORDER_MOTOROLA
                                     : EXIF_BYTE_ORDER_INTEL);
    mnote_walk(ed);
    exif_data_set_byte_order(ed, o);
    mnote_walk(ed);
    exif_data_unref(ed);
  }
  exif_mem_unref(mem);
  free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // New route first: synthesized Pentax maker note, value stringification
  // and byte-order swapping.
  pentax_route(data, size);

  // Anchor: same bytes-to-API mapping as the reference harness.
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    mnote_walk(image);
    exif_data_foreach_content(image, data_func, NULL);
    ExifByteOrder o = exif_data_get_byte_order(image);
    exif_data_set_byte_order(image, o == EXIF_BYTE_ORDER_INTEL
                                        ? EXIF_BYTE_ORDER_MOTOROLA
                                        : EXIF_BYTE_ORDER_INTEL);
    mnote_walk(image);
    exif_data_unref(image);
  }
  return 0;
}