#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>

static void quiet_log(ExifLog *log, ExifLogCode code, const char *domain,
                      const char *format, va_list args, void *user) {
  (void)log; (void)code; (void)domain; (void)user;
  char tmp[256];
  vsnprintf(tmp, sizeof(tmp), format, args);
}

static void walk_mnote(ExifMnoteData *mn) {
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  for (unsigned int i = 0; i < num; ++i) {
    char buf[1024];
    exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // New route: default allocator + dedicated log, attached before parsing.
  ExifMem *mem = exif_mem_new_default();
  if (!mem) return 0;
  ExifLog *log = exif_log_new();
  if (log) exif_log_set_func(log, quiet_log, NULL);

  ExifData *ed = exif_data_new_mem(mem);
  if (!ed) {
    if (log) exif_log_unref(log);
    exif_mem_unref(mem);
    return 0;
  }
  if (log) exif_data_log(ed, log);

  // Anchor: same bytes-to-API mapping as the reference harness.
  exif_data_load_data(ed, data, (unsigned int)size);

  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (mn) {
    // Keep the makernote alive independently of its parent ExifData.
    exif_mnote_data_ref(mn);
    if (log) exif_mnote_data_log(mn, log);
    walk_mnote(mn);

    // Re-entrant load of the same makernote parser with the same buffer
    // that interpret_maker_note handed it (starts at the Exif header).
    static const unsigned char kExifHeader[6] = {'E', 'x', 'i', 'f', 0, 0};
    if (size >= 6 && !memcmp(data, kExifHeader, 6)) {
      unsigned int ds = (unsigned int)size;
      exif_mnote_data_load(mn, data, ds);
      walk_mnote(mn);
      // Shorter views of the same buffer: drives the bounds checks with
      // buf_size smaller than what the stored offset assumed.
      if (size > 1) {
        exif_mnote_data_load(mn, data, ds / 2);
        walk_mnote(mn);
      }
      if (size > 22) {
        exif_mnote_data_load(mn, data, ds - 1);
        walk_mnote(mn);
      }
    }
  }

  exif_data_fix(ed);
  unsigned char *out = NULL;
  unsigned int osz = 0;
  exif_data_save_data(ed, &out, &osz);
  free(out);
  exif_data_unref(ed);

  if (mn) {
    // Parent ExifData is gone; makernote must still be self-consistent.
    walk_mnote(mn);
    exif_mnote_data_unref(mn);
  }

  if (log) exif_log_unref(log);
  exif_mem_unref(mem);
  return 0;
}