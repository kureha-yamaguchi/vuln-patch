#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* --- helpers to drive value interpretation after load --- */

static void dump_value(ExifEntry *entry, void *user_data) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

static void data_dump(ExifData *data) {
  exif_data_foreach_content(data, data_func, NULL);
}

/* Walk every MakerNote entry's value - this reaches
 * mnote_canon_entry_get_value / mnote_canon_entry_count_values when a
 * Canon MakerNote has been loaded. */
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

/* little-endian writers into a buffer of known capacity */
static void put16(unsigned char *p, unsigned int v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, unsigned int v) {
  p[0] = (unsigned char)(v & 0xff);
  p[1] = (unsigned char)((v >> 8) & 0xff);
  p[2] = (unsigned char)((v >> 16) & 0xff);
  p[3] = (unsigned char)((v >> 24) & 0xff);
}

/*
 * Build an EXIF blob that contains a Canon MakerNote whose body holds a
 * single SHORT-format tag (e.g. SETTINGS_1 = 0x0001) carrying a tiny,
 * fuzzer-controlled payload. After the Canon loader stores entry->data /
 * entry->size, the value getter path calls mnote_canon_entry_count_values
 * which does exif_get_short(entry->data) and MIN(entry->size - 2, val);
 * if size < 2 or data holds fewer bytes than claimed, this over-reads.
 *
 * Layout (all Intel / little-endian):
 *   "Exif\0\0"                 6 bytes  EXIF header
 *   TIFF header               8 bytes  "II" 0x2a 0x00, IFD0 offset=8
 *   IFD0:
 *     count = 2
 *     entry[0]: Make tag (0x010f) ASCII "Canon\0" -> makes Canon identify
 *     entry[1]: MakerNote tag (0x927c) UNDEFINED, points at the mn body
 *     next IFD = 0
 *     Make string data
 *     MakerNote body:
 *       count = 1
 *       entry: tag=settingsTag format=SHORT(3) components=compCount
 *              value/offset field (4 bytes) = fuzzer short data (if fits)
 *       next IFD = 0
 */
static unsigned char *build_canon(const uint8_t *data, size_t size,
                                  unsigned int *out_len) {
  /* carve controlling fields from fuzz bytes */
  unsigned int settingsTag = 0x0001; /* SETTINGS_1 */
  unsigned int compCount = 1;
  unsigned int mnValue = 0;

  if (size >= 1) {
    /* select among the SHORT-array Canon tags that reach count_values */
    static const unsigned short cands[] = {
        0x0001, /* SETTINGS_1 */
        0x0004, /* SETTINGS_2 */
        0x000f, /* CUSTOM_FUNCS */
        0x00a0  /* COLOR_INFORMATION */
    };
    settingsTag = cands[data[0] % 4];
  }
  if (size >= 3) {
    /* attacker-controlled component count (not clamped) */
    compCount = (unsigned int)data[1] | ((unsigned int)data[2] << 8);
  }
  if (size >= 5) {
    mnValue = (unsigned int)data[3] | ((unsigned int)data[4] << 8);
  }

  /* ---- MakerNote body ---- */
  /* 2 (count) + 12 (one entry) + 4 (next-IFD) = 18 bytes */
  const unsigned int mn_body_len = 2 + 12 + 4;
  unsigned char mn[18];
  memset(mn, 0, sizeof(mn));
  put16(mn + 0, 1); /* one entry */
  /* entry at offset 2 */
  put16(mn + 2, settingsTag);        /* tag */
  put16(mn + 4, 3);                  /* format = SHORT */
  put32(mn + 6, compCount);          /* components (attacker controlled) */
  /* value/offset field at mn+10, 4 bytes. For SHORT, inline size =
   * 2*compCount. If it fits in 4 bytes it's inline; otherwise it's an
   * offset into the tiff. We keep the inline short payload here so the
   * Canon loader stores a small entry->data. */
  put16(mn + 10, mnValue);
  put16(mn + 12, 0);
  /* next IFD at mn+14 (offset 14) */
  put32(mn + 14, 0);

  /* ---- Make string ---- */
  const char makeStr[] = "Canon\0";
  const unsigned int makeLen = (unsigned int)sizeof(makeStr); /* incl NUL */

  /* ---- TIFF segment layout ---- */
  /* TIFF starts at EXIF header + 6. All IFD offsets are relative to TIFF. */
  const unsigned int tiff_header = 8;          /* II 2a offset(=8) */
  const unsigned int ifd0_off = 8;             /* IFD0 right after header */
  const unsigned int ifd0_count = 2;
  const unsigned int ifd0_size = 2 + ifd0_count * 12 + 4; /* 2+24+4 = 30 */

  unsigned int cur = ifd0_off + ifd0_size;     /* where data area begins */

  unsigned int make_data_off = cur;
  cur += makeLen;
  /* align not strictly required for EXIF parsing here */

  unsigned int mn_data_off = cur;
  cur += mn_body_len;

  unsigned int tiff_len = cur; /* total TIFF bytes */

  unsigned int total = 6 + tiff_len;
  unsigned char *blob = (unsigned char *)malloc(total);
  if (!blob) return NULL;
  memset(blob, 0, total);

  /* EXIF header */
  memcpy(blob, "Exif\0\0", 6);

  unsigned char *t = blob + 6; /* TIFF base */

  /* TIFF header */
  t[0] = 'I';
  t[1] = 'I';
  put16(t + 2, 0x002a);
  put32(t + 4, ifd0_off);

  /* IFD0 */
  unsigned char *p = t + ifd0_off;
  put16(p, ifd0_count);
  unsigned char *e0 = p + 2;

  /* entry 0: Make (0x010f), ASCII (2), count=makeLen, offset=make_data_off */
  put16(e0 + 0, 0x010f);
  put16(e0 + 2, 2); /* ASCII */
  put32(e0 + 4, makeLen);
  put32(e0 + 8, make_data_off);

  /* entry 1: MakerNote (0x927c), UNDEFINED (7), count=mn_body_len,
   * offset=mn_data_off */
  unsigned char *e1 = e0 + 12;
  put16(e1 + 0, 0x927c);
  put16(e1 + 2, 7); /* UNDEFINED */
  put32(e1 + 4, mn_body_len);
  put32(e1 + 8, mn_data_off);

  /* next IFD = 0 */
  put32(e0 + 24, 0);

  /* Make string data */
  memcpy(t + make_data_off, makeStr, makeLen);

  /* MakerNote body */
  memcpy(t + mn_data_off, mn, mn_body_len);

  *out_len = total;
  return blob;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  /* --------------------------------------------------------------- */
  /* 1) ANCHOR: feed the raw fuzz bytes exactly like the reference    */
  /*    harness so the recorded PoC still reaches the Apple MakerNote */
  /*    load path (exif_get_sshort). Same byte-to-API mapping.        */
  /* --------------------------------------------------------------- */
  {
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
      exif_data_get_mnote_data(image);
      data_dump(image);
      mnote_dump(image);
      unsigned char *buf = NULL;
      unsigned int sz = 0;
      exif_data_save_data(image, &buf, &sz);
      free(buf);
      exif_data_fix(image);
      exif_data_unref(image);
    }
  }

  /* --------------------------------------------------------------- */
  /* 2) NEW ROUTE (H4): build a Canon MakerNote container from the    */
  /*    fuzz bytes and drive it through the value-interpretation path */
  /*    so mnote_canon_entry_get_value / count_values execute on an   */
  /*    attacker-shaped entry (short data / tiny size). This reaches  */
  /*    exif_get_short(entry->data) and MIN(entry->size-2, val).      */
  /* --------------------------------------------------------------- */
  {
    unsigned int clen = 0;
    unsigned char *cblob = build_canon(data, size, &clen);
    if (cblob) {
      ExifData *cimg = exif_data_new_from_data(cblob, clen);
      if (cimg) {
        /* Ensure the Canon MakerNote is loaded and interpreted. */
        exif_data_get_mnote_data(cimg);
        /* Walk mnote values -> mnote_canon_entry_get_value ->
         * mnote_canon_entry_count_values. */
        mnote_dump(cimg);
        /* Also walk the standard IFD entries. */
        data_dump(cimg);
        exif_data_fix(cimg);
        exif_data_unref(cimg);
      }
      free(cblob);
    }
  }

  return 0;
}