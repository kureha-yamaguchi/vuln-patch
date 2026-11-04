#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>

// H3: exif_data_load_data on a plain EXIF/TIFF container (no MakerNote
// needed). The harness builds the 'Exif\0\0' + TIFF header itself and splices
// fuzz bytes into the IFD0 offset dword and the IFD body. Byte order and the
// parser options also come from the fuzz input. The parse runs with an
// attached ExifLog, which is a new route through exif_data_log, so the
// corrupt-data branches log through a real callback.
// After that, the raw input goes through the reference mapping as the anchor.

static ExifMem *g_mem = nullptr;
static ExifLog *g_log = nullptr;
static unsigned long g_corrupt = 0;

static void log_cb(ExifLog *log, ExifLogCode code, const char *domain,
                   const char *format, va_list args, void *user) {
  (void)log; (void)domain; (void)format; (void)args; (void)user;
  if (code == EXIF_LOG_CODE_CORRUPT_DATA) g_corrupt++;
}

static void dump_value(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, user_data);
}

static void mnote_dump(ExifData *data) {
  ExifMnoteData *mn = exif_data_get_mnote_data(data);
  if (!mn) return;
  int num = exif_mnote_data_count(mn);
  for (int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

static void exercise(ExifData *ed) {
  exif_data_foreach_content(ed, data_func, NULL);
  mnote_dump(ed);
  unsigned char *out = NULL;
  unsigned int osz = 0;
  exif_data_save_data(ed, &out, &osz);
  free(out);
  exif_data_fix(ed);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_mem) {
    g_mem = exif_mem_new_default();
    g_log = exif_log_new();
    if (g_log) exif_log_set_func(g_log, log_cb, NULL);
  }

  // ---- 1) Constructed plain-EXIF container (new route) ----
  if (size >= 5) {
    uint8_t ctl = data[0];
    bool motorola = (ctl & 1) != 0;
    const uint8_t *ofs_bytes = data + 1;  // full-range IFD0 offset dword
    const uint8_t *payload = data + 5;
    size_t plen = size - 5;
    if (plen > 0x20000) plen = 0x20000;

    size_t blen = 6 + 8 + plen;
    unsigned char *buf = (unsigned char *)malloc(blen);
    if (buf) {
      memcpy(buf, "Exif\0\0", 6);
      if (motorola) {
        memcpy(buf + 6, "MM\0*", 4);
      } else {
        memcpy(buf + 6, "II*\0", 4);
      }
      memcpy(buf + 10, ofs_bytes, 4);  // raw: libFuzzer sees whole range
      if (plen) memcpy(buf + 14, payload, plen);

      ExifData *ed = exif_data_new_mem(g_mem);
      if (ed) {
        if (g_log) exif_data_log(ed, g_log);
        if (ctl & 2) exif_data_unset_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
        if (ctl & 4) exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
        if (ctl & 8) exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
        exif_data_load_data(ed, buf, (unsigned int)blen);
        exercise(ed);
        exif_data_unref(ed);
      }
      free(buf);
    }
  }

  // ---- 2) Anchor: raw bytes, same mapping as reference harness ----
  ExifData *image = exif_data_new();
  if (image) {
    if (g_log) exif_data_log(image, g_log);
    exif_data_load_data(image, data, (unsigned int)size);
    exercise(image);
    exif_data_unref(image);
  }
  return 0;
}