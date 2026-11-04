#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdarg>
#include <cstdio>
#include <cstring>

/* Count log messages emitted while parsing (route through exif_data_log). */
struct LogCounter {
  unsigned int corrupt;
  unsigned int total;
};

static void log_func(ExifLog *log, ExifLogCode code, const char *domain,
                     const char *format, va_list args, void *user) {
  (void)log; (void)domain; (void)format; (void)args;
  LogCounter *c = (LogCounter *)user;
  if (!c) return;
  c->total++;
  if (code == EXIF_LOG_CODE_CORRUPT_DATA) c->corrupt++;
}

static void mnote_dump(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (mn) {
    int num = exif_mnote_data_count(mn);
    for (int i = 0; i < num; ++i) {
      char buf[1024];
      exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
    }
  }
}

static void dump_value(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, user_data);
}

static unsigned int total_entries(ExifData *ed) {
  unsigned int n = 0;
  for (int i = 0; i < EXIF_IFD_COUNT; ++i)
    if (ed->ifd[i]) n += ed->ifd[i]->count;
  return n;
}

/*
 * Build a plain Exif/TIFF container whose IFD0 offset and IFD0 entry count
 * come straight from the fuzz bytes (whole range, no clamping), then parse it
 * with a logger attached. This exercises the IFD0 / IFD1-pointer arithmetic
 * in exif_data_load_data with no MakerNote involved.
 */
static void synthetic_ifd_route(const uint8_t *data, size_t size) {
  if (size < 8) return;
  uint32_t ifd0_off = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
                      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
  bool motorola = (data[4] & 1) != 0;
  uint8_t cnt_lo = data[5], cnt_hi = data[6];
  uint8_t dtype = data[7];
  const uint8_t *payload = data + 8;
  size_t plen = size - 8;
  if (plen > 0x10000) plen = 0x10000;

  /* "Exif\0\0" + TIFF header(8) + count(2) + payload */
  size_t blen = 6 + 8 + 2 + plen;
  unsigned char *buf = (unsigned char *)malloc(blen);
  if (!buf) return;
  memcpy(buf, "Exif\0\0", 6);
  if (motorola) {
    buf[6] = 'M'; buf[7] = 'M';
    buf[8] = 0x00; buf[9] = 0x2a;
    buf[10] = (ifd0_off >> 24) & 0xff; buf[11] = (ifd0_off >> 16) & 0xff;
    buf[12] = (ifd0_off >> 8) & 0xff;  buf[13] = ifd0_off & 0xff;
    buf[14] = cnt_hi; buf[15] = cnt_lo;
  } else {
    buf[6] = 'I'; buf[7] = 'I';
    buf[8] = 0x2a; buf[9] = 0x00;
    buf[10] = ifd0_off & 0xff;         buf[11] = (ifd0_off >> 8) & 0xff;
    buf[12] = (ifd0_off >> 16) & 0xff; buf[13] = (ifd0_off >> 24) & 0xff;
    buf[14] = cnt_lo; buf[15] = cnt_hi;
  }
  if (plen) memcpy(buf + 16, payload, plen);

  ExifLog *log = exif_log_new();
  LogCounter counter = {0, 0};
  ExifData *ed = exif_data_new();
  if (ed) {
    if (log) {
      exif_log_set_func(log, log_func, &counter);
      exif_data_log(ed, log);
    }
    exif_data_set_data_type(ed, (ExifDataType)(dtype % EXIF_DATA_TYPE_COUNT));

    exif_data_load_data(ed, buf, (unsigned int)blen);

    /* Oracle 1: if any entry was parsed, the byte order must match header. */
    if (total_entries(ed) > 0) {
      ExifByteOrder want = motorola ? EXIF_BYTE_ORDER_MOTOROLA
                                    : EXIF_BYTE_ORDER_INTEL;
      if (exif_data_get_byte_order(ed) != want) {
        fprintf(stderr, "[oracle:byteorder] parsed entries with wrong order\n");
        abort();
      }
    }
    /* Oracle 2: thumbnail must have been carved from inside the buffer. */
    if (ed->data && ed->size > blen) {
      fprintf(stderr, "[oracle:thumb] thumbnail size %u > input %zu\n",
              ed->size, blen);
      abort();
    }

    /* Look up entries by tag through the content API (IFD pointer tags). */
    for (int i = 0; i < EXIF_IFD_COUNT; ++i) {
      if (!ed->ifd[i]) continue;
      ExifEntry *e = exif_content_get_entry(ed->ifd[i], EXIF_TAG_EXIF_IFD_POINTER);
      if (e) { char v[256]; exif_entry_get_value(e, v, sizeof(v)); }
      e = exif_content_get_entry(ed->ifd[i], EXIF_TAG_MAKER_NOTE);
      if (e) { char v[256]; exif_entry_get_value(e, v, sizeof(v)); }
    }
    exif_data_foreach_content(ed, data_func, NULL);
    (void)exif_data_get_data_type(ed);
    exif_data_unref(ed);
  }
  if (log) exif_log_unref(log);
  free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* New route first: fuzz-controlled IFD0 offset / entry count container. */
  synthetic_ifd_route(data, size);

  /* Anchor: raw bytes, same mapping as the reference harness, with a logger. */
  ExifLog *log = exif_log_new();
  LogCounter counter = {0, 0};
  ExifData *image = exif_data_new();
  if (image) {
    if (log) {
      exif_log_set_func(log, log_func, &counter);
      exif_data_log(image, log);
    }
    exif_data_load_data(image, data, (unsigned int)size);

    if (image->data && image->size > size) {
      fprintf(stderr, "[oracle:thumb-raw] thumbnail size %u > input %zu\n",
              image->size, size);
      abort();
    }

    exif_data_foreach_content(image, data_func, NULL);
    mnote_dump(image);
    exif_data_fix(image);
    exif_data_unref(image);
  }
  if (log) exif_log_unref(log);
  return 0;
}