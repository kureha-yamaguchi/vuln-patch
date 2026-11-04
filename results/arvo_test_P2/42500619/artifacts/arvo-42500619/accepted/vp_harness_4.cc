#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdarg>

/* Log sink: actually formats every message so the format/argument pairs
 * emitted by the MakerNote loaders (e.g. "%u vs size %u") are evaluated. */
static void log_sink(ExifLog *log, ExifLogCode code, const char *domain,
                     const char *format, va_list args, void *user) {
  (void)log;
  (void)user;
  char buf[512];
  const char *title = exif_log_code_get_title(code);
  (void)title;
  (void)domain;
  if (format) {
    va_list cp;
    va_copy(cp, args);
    vsnprintf(buf, sizeof(buf), format, cp);
    va_end(cp);
  }
}

static void mnote_walk(ExifData *ed) {
  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (!mn) return;
  int num = exif_mnote_data_count(mn);
  for (int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

static void dump_value(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  (void)user_data;
  exif_content_foreach_entry(content, dump_value, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!data || size == 0) return 0;

  /* New route: explicit allocator + attached logger + option tweaks,
   * then exif_data_load_data on the raw fuzz bytes (same mapping as the
   * reference harness: the whole buffer, unmodified). */
  ExifMem *mem = exif_mem_new_default();
  if (!mem) return 0;
  ExifLog *log = exif_log_new_mem(mem);
  if (log) exif_log_set_func(log, log_sink, NULL);

  ExifData *ed = exif_data_new_mem(mem);
  if (!ed) {
    if (log) exif_log_unref(log);
    exif_mem_unref(mem);
    return 0;
  }
  if (log) exif_data_log(ed, log);
  /* Keep everything the parser sees; don't let fix-up hide corrupt data. */
  exif_data_unset_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
  exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);

  exif_data_load_data(ed, data, (unsigned int)size);

  exif_data_foreach_content(ed, data_func, NULL);
  mnote_walk(ed);

  /* Flip byte order: propagates to the MakerNote via set_byte_order. */
  ExifByteOrder o = exif_data_get_byte_order(ed);
  exif_data_set_byte_order(ed, o == EXIF_BYTE_ORDER_INTEL
                                   ? EXIF_BYTE_ORDER_MOTOROLA
                                   : EXIF_BYTE_ORDER_INTEL);
  mnote_walk(ed);

  /* Serialize and re-parse the produced blob through the same loader,
   * re-entering interpret_maker_note / the MakerNote loader with
   * library-generated offsets. */
  unsigned char *out = NULL;
  unsigned int out_sz = 0;
  exif_data_save_data(ed, &out, &out_sz);
  if (out && out_sz) {
    ExifData *ed2 = exif_data_new_mem(mem);
    if (ed2) {
      if (log) exif_data_log(ed2, log);
      exif_data_load_data(ed2, out, out_sz);
      exif_data_foreach_content(ed2, data_func, NULL);
      mnote_walk(ed2);
      exif_data_unref(ed2);
    }
  }
  free(out);

  exif_data_fix(ed);
  mnote_walk(ed);
  exif_data_unref(ed);

  if (log) exif_log_unref(log);
  exif_mem_unref(mem);
  return 0;
}