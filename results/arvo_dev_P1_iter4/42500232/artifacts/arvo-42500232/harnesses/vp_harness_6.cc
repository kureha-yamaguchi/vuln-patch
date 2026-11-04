#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>

static ExifMem *g_mem = nullptr;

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
  (void)user_data;
  exif_content_foreach_entry(content, dump_value, NULL);
}

/* Load a buffer through exif_data_new_mem + exif_data_load_data with a given
 * option profile, then walk everything that was parsed. */
static void load_and_walk(const unsigned char *buf, unsigned int len,
                          int profile) {
  ExifData *ed = exif_data_new_mem(g_mem);
  if (!ed) return;
  switch (profile) {
    case 0:
      exif_data_unset_option(ed, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
      break;
    case 1:
      exif_data_set_option(ed, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
      exif_data_set_option(ed, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
      break;
    default:
      break;
  }
  exif_data_load_data(ed, buf, len);
  exif_data_foreach_content(ed, data_func, NULL);
  mnote_dump(ed);
  unsigned char *out = NULL;
  unsigned int osz = 0;
  exif_data_save_data(ed, &out, &osz);
  free(out);
  exif_data_unref(ed);
}

/* Build FF D8 FF E1 <len16> [pad] <payload>, buffer padded with zeros to at
 * least the declared segment length so the declared length is the only
 * thing lying about the data. */
static void wrap_and_load(const uint8_t *data, size_t size, unsigned int app1len,
                          size_t pad, int profile) {
  size_t hdr = 6 + pad;
  size_t body = size;
  if (app1len > body + pad) body = app1len;  // zero-pad to declared length
  size_t total = hdr + body;
  unsigned char *w = (unsigned char *)malloc(total);
  if (!w) return;
  memset(w, 0, total);
  w[0] = 0xff;
  w[1] = 0xd8;  // SOI
  w[2] = 0xff;
  w[3] = 0xe1;  // APP1
  w[4] = (unsigned char)((app1len >> 8) & 0xff);
  w[5] = (unsigned char)(app1len & 0xff);
  if (pad) memset(w + 6, 0x00, pad);
  if (size) memcpy(w + hdr, data, size);
  load_and_walk(w, (unsigned int)total, profile);
  free(w);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (!g_mem) {
    g_mem = exif_mem_new_default();
    if (!g_mem) return 0;
  }
  if (size > 0x100000) return 0;

  // 1) JPEG-marker route (H4): standard APP1 wrapping, Exif at segment start,
  //    exact segment length. Drives exif_data_load_data's marker-scan branch.
  if (size + 2 <= 0xffff) {
    wrap_and_load(data, size, (unsigned int)(size + 2), 0, 0);
    // Alternate layout: one filler byte before "Exif" (covers a d+4 header
    // probe in the marker scanner).
    if (size + 3 <= 0xffff)
      wrap_and_load(data, size, (unsigned int)(size + 3), 1, 1);
  }

  // 2) Fuzzer-owned APP1 length: taken from the trailing two bytes so the
  //    payload itself stays byte-identical. Truncation shrinks ds relative to
  //    the maker-note offset carried inside the TIFF body.
  if (size >= 2) {
    unsigned int l = ((unsigned int)data[size - 2] << 8) | data[size - 1];
    // keep the declared length within the buffer we actually build
    if (l >= 2) wrap_and_load(data, size, l, 0, 2);
  }

  // 3) Raw anchor: same byte mapping as the reference harness, but through
  //    exif_data_new_mem + exif_data_load_data directly.
  {
    ExifData *ed = exif_data_new_mem(g_mem);
    if (ed) {
      exif_data_load_data(ed, data, (unsigned int)size);
      exif_data_get_mnote_data(ed);
      exif_data_foreach_content(ed, data_func, NULL);
      mnote_dump(ed);
      unsigned char *buf = NULL;
      unsigned int sz = 0;
      exif_data_save_data(ed, &buf, &sz);
      free(buf);
      exif_data_fix(ed);
      exif_data_unref(ed);
    }
  }

  return 0;
}