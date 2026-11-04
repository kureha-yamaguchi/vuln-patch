#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>

// FNV-1a style mixing of every entry's (tag, format, components, value string).
static void mix_bytes(uint64_t *h, const void *p, size_t n) {
  const unsigned char *b = (const unsigned char *)p;
  for (size_t i = 0; i < n; ++i) {
    *h ^= b[i];
    *h *= 1099511628211ULL;
  }
}

static void hash_entry(ExifEntry *e, void *ud) {
  uint64_t *h = (uint64_t *)ud;
  char buf[256];
  memset(buf, 0, sizeof(buf));
  exif_entry_get_value(e, buf, sizeof(buf));
  unsigned int tag = (unsigned int)e->tag;
  unsigned int fmt = (unsigned int)e->format;
  unsigned long comps = (unsigned long)e->components;
  mix_bytes(h, &tag, sizeof(tag));
  mix_bytes(h, &fmt, sizeof(fmt));
  mix_bytes(h, &comps, sizeof(comps));
  mix_bytes(h, buf, strnlen(buf, sizeof(buf)));
}

static void hash_content(ExifContent *c, void *ud) {
  exif_content_foreach_entry(c, hash_entry, ud);
}

static uint64_t hash_data(ExifData *ed) {
  uint64_t h = 1469598103934665603ULL;
  exif_data_foreach_content(ed, hash_content, &h);
  return h;
}

static void dump_value(ExifEntry *entry, void *) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 6) return 0;

  // ---- Route 1 (H6): harness-built Exif/TIFF container, plain IFD parsing ----
  // data[0]   : flags (bit0 selects II / MM)
  // data[1..4]: raw IFD0 offset bytes (whole 32-bit range, not clamped)
  // data[5..] : TIFF body following the 8-byte TIFF header
  {
    const bool motorola = (data[0] & 1) != 0;
    size_t body_len = size - 5;
    if (body_len > 0xfff0) body_len = 0xfff0;
    size_t total = 14 + body_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (buf) {
      memcpy(buf, "Exif\0\0", 6);
      if (motorola) {
        buf[6] = 'M'; buf[7] = 'M';
        buf[8] = 0x00; buf[9] = 0x2a;
      } else {
        buf[6] = 'I'; buf[7] = 'I';
        buf[8] = 0x2a; buf[9] = 0x00;
      }
      memcpy(buf + 10, data + 1, 4);
      memcpy(buf + 14, data + 5, body_len);

      ExifData *ed = exif_data_new();
      if (ed) {
        exif_data_load_data(ed, buf, (unsigned int)total);

        uint64_t h1 = hash_data(ed);
        ExifByteOrder o = exif_data_get_byte_order(ed);
        ExifByteOrder other = (o == EXIF_BYTE_ORDER_INTEL)
                                  ? EXIF_BYTE_ORDER_MOTOROLA
                                  : EXIF_BYTE_ORDER_INTEL;

        // Swap every entry's data (exif_array_set_byte_order -> exif_get_sshort
        // over entry buffers sized from file-controlled components).
        exif_data_set_byte_order(ed, other);
        (void)hash_data(ed);  // value formatting in the swapped order
        ExifEntry *ori = exif_data_get_entry(ed, EXIF_TAG_ORIENTATION);
        if (ori) {
          char vb[128];
          exif_entry_get_value(ori, vb, sizeof(vb));
        }
        exif_data_set_byte_order(ed, o);
        uint64_t h2 = hash_data(ed);

        if (h1 != h2) {
          fprintf(stderr,
                  "[oracle:byteorder-roundtrip] entry values changed after "
                  "swapping byte order twice\n");
          abort();
        }

        exif_data_fix(ed);
        exif_data_unref(ed);
      }
      free(buf);
    }
  }

  // ---- Route 2: anchored, same bytes-to-API mapping as the reference ----
  ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
  if (image) {
    exif_data_foreach_content(image, data_func, NULL);
    ExifByteOrder o = exif_data_get_byte_order(image);
    exif_data_set_byte_order(image, o == EXIF_BYTE_ORDER_INTEL
                                        ? EXIF_BYTE_ORDER_MOTOROLA
                                        : EXIF_BYTE_ORDER_INTEL);
    exif_data_foreach_content(image, data_func, NULL);
    unsigned char *sbuf = NULL;
    unsigned int sz = 0;
    exif_data_save_data(image, &sbuf, &sz);
    free(sbuf);
    exif_data_unref(image);
  }
  return 0;
}