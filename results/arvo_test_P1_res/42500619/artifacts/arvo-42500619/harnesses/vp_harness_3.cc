#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include <libexif/exif-log.h>
#include <libexif/exif-mem.h>

/* Custom allocator: same semantics as the default (zeroed memory), but routed
 * through exif_mem_new so the ExifMem-supplied path is exercised. */
static void *fz_alloc(ExifLong ds) { return calloc((size_t)ds, 1); }
static void *fz_realloc(void *p, ExifLong ds) { return realloc(p, (size_t)ds); }
static void fz_free(void *p) { free(p); }

/* Log sink that actually formats every message, so exif_log/exif_logv run
 * through a real consumer for every corrupt-data diagnostic. */
static void fz_log_func(ExifLog *log, ExifLogCode code, const char *domain,
                        const char *format, va_list args, void *user) {
  (void)log;
  (void)user;
  char buf[512];
  vsnprintf(buf, sizeof(buf), format, args);
  const char *t = exif_log_code_get_title(code);
  const char *m = exif_log_code_get_message(code);
  (void)t;
  (void)m;
  (void)domain;
}

static void dump_value(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, user_data);
}

static void mnote_walk(ExifData *ed) {
  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_id(mn, i);
    exif_mnote_data_get_name(mn, i);
    exif_mnote_data_get_title(mn, i);
    exif_mnote_data_get_description(mn, i);
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!data || size == 0) return 0;

  ExifMem *mem = exif_mem_new(fz_alloc, fz_realloc, fz_free);
  if (!mem) return 0;
  ExifLog *log = exif_log_new_mem(mem);
  if (log) exif_log_set_func(log, fz_log_func, NULL);

  /* Route 1: ExifData built on a caller-supplied ExifMem with a log attached,
   * loaded directly with the raw fuzz bytes (same mapping as the reference
   * harness: whole buffer, no prefix). */
  ExifData *ed = exif_data_new_mem(mem);
  if (ed) {
    if (log) exif_data_log(ed, log);
    /* Vary options from the trailing byte without consuming input bytes. */
    uint8_t sel = data[size - 1];
    if (sel & 1) exif_data_set_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
    if (sel & 2) exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);

    exif_data_load_data(ed, data, (unsigned int)size);

    exif_data_foreach_content(ed, data_func, NULL);
    mnote_walk(ed);

    unsigned char *sbuf = NULL;
    unsigned int ssz = 0;
    exif_data_save_data(ed, &sbuf, &ssz);
    if (sbuf && ssz) {
      /* Re-parse the serialized form on a fresh object with the same mem/log:
       * maker notes are re-interpreted at new offsets. */
      ExifData *ed2 = exif_data_new_mem(mem);
      if (ed2) {
        if (log) exif_data_log(ed2, log);
        exif_data_load_data(ed2, sbuf, ssz);
        mnote_walk(ed2);
        exif_data_unref(ed2);
      }
    }
    free(sbuf);
    exif_data_unref(ed);
  }

  /* Route 2: the loader built on the custom mem/log; pull its buffer out
   * and feed it through exif_data_load_data on a mem-backed ExifData. */
  ExifLoader *ld = exif_loader_new_mem(mem);
  if (ld) {
    if (log) exif_loader_log(ld, log);
    exif_loader_write(ld, (unsigned char *)data, (unsigned int)size);
    const unsigned char *lbuf = NULL;
    unsigned int lsz = 0;
    exif_loader_get_buf(ld, &lbuf, &lsz);
    if (lbuf && lsz) {
      ExifData *ed3 = exif_data_new_mem(mem);
      if (ed3) {
        if (log) exif_data_log(ed3, log);
        exif_data_load_data(ed3, lbuf, lsz);
        mnote_walk(ed3);
        exif_data_fix(ed3);
        exif_data_unref(ed3);
      }
    }
    exif_loader_unref(ld);
  }

  if (log) exif_log_unref(log);
  exif_mem_unref(mem);
  return 0;
}