#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <stddef.h>
#include <stdlib.h>

#include <cstdint>
#include <cstring>

// Walk every MakerNote entry, formatting it into a heap buffer of exactly
// `maxlen` bytes so that any overrun is caught by ASan. For a Canon MakerNote
// this drives mnote_canon_entry_get_value. That function reads entry data with
// exif_get_short/exif_get_sshort and trusts that the buffer matches the
// component count taken from the file.
static void mnote_walk(ExifData *ed, unsigned int maxlen) {
  ExifMnoteData *mn = exif_data_get_mnote_data(ed);
  if (!mn) return;
  unsigned int num = exif_mnote_data_count(mn);
  if (num > 4096) num = 4096;
  char *buf = (char *)malloc(maxlen ? maxlen : 1);
  if (!buf) return;
  for (unsigned int i = 0; i < num; ++i) {
    (void)exif_mnote_data_get_id(mn, i);
    (void)exif_mnote_data_get_name(mn, i);
    (void)exif_mnote_data_get_title(mn, i);
    (void)exif_mnote_data_get_description(mn, i);
    exif_mnote_data_get_value(mn, i, buf, maxlen);
    // Also use a full-size buffer, so the formatter runs to completion.
    char big[1024];
    exif_mnote_data_get_value(mn, i, big, sizeof(big));
  }
  free(buf);
}

struct DumpCtx {
  unsigned int maxlen;
};

static void dump_value(ExifEntry *entry, void *user_data) {
  DumpCtx *c = (DumpCtx *)user_data;
  char big[1024];
  exif_entry_get_value(entry, big, sizeof(big));
  char *buf = (char *)malloc(c->maxlen ? c->maxlen : 1);
  if (buf) {
    exif_entry_get_value(entry, buf, c->maxlen);
    free(buf);
  }
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, user_data);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Derive knobs from the input without altering the bytes that are parsed.
  uint8_t k1 = data[size - 1];
  uint8_t k2 = data[size / 2];
  unsigned int maxlen = 1u + ((unsigned int)k1 | ((unsigned int)(k2 & 3) << 8));

  // Pass 1: same mapping as the reference harness.
  ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
  if (image) {
    DumpCtx ctx{maxlen};
    mnote_walk(image, maxlen);
    exif_data_foreach_content(image, data_func, &ctx);

    // Re-entrant path: save, then reload the serialized form and walk again.
    unsigned char *sbuf = NULL;
    unsigned int ssz = 0;
    exif_data_save_data(image, &sbuf, &ssz);
    if (sbuf && ssz) {
      ExifData *re = exif_data_new_from_data(sbuf, ssz);
      if (re) {
        mnote_walk(re, maxlen);
        exif_data_unref(re);
      }
    }
    free(sbuf);
    exif_data_fix(image);
    mnote_walk(image, maxlen);
    exif_data_unref(image);
  }

  // Pass 2: same bytes, different data options. The Canon MakerNote is
  // created with data->priv->options, which change how its subtags are
  // enumerated and formatted.
  ExifData *ed2 = exif_data_new();
  if (ed2) {
    if (k1 & 1)
      exif_data_unset_option(ed2, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
    else
      exif_data_set_option(ed2, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
    if (k1 & 2)
      exif_data_unset_option(ed2, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
    else
      exif_data_set_option(ed2, EXIF_DATA_OPTION_FOLLOW_SPECIFICATION);
    if (k1 & 4)
      exif_data_set_option(ed2, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
    else
      exif_data_unset_option(ed2, EXIF_DATA_OPTION_DONT_CHANGE_MAKER_NOTE);
    exif_data_load_data(ed2, data, (unsigned int)size);
    mnote_walk(ed2, maxlen);
    DumpCtx ctx2{maxlen};
    exif_data_foreach_content(ed2, data_func, &ctx2);
    exif_data_unref(ed2);
  }

  return 0;
}