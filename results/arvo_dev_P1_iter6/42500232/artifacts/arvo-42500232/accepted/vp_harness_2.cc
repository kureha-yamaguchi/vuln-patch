#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Exercise the parsed EXIF/MakerNote state the same way the reference
 * harness does, so we drive the input as deep as possible. */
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

static void run_blob(const unsigned char *d, unsigned int sz) {
  ExifData *image = exif_data_new_from_data(d, sz);
  if (image) {
    exif_data_get_mnote_data(image);
    data_dump(image);
    mnote_dump(image);
    unsigned char *buf = NULL;
    unsigned int outsz = 0;
    exif_data_save_data(image, &buf, &outsz);
    free(buf);
    exif_data_fix(image);
    exif_data_unref(image);
  }
}

/* Little-endian writers (TIFF II byte order). */
static void put16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(unsigned char *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* ---- ANCHOR: feed the raw bytes exactly as the reference harness does.
   * This keeps the recorded PoC valid as a seed and keeps any direct
   * container (Apple etc.) reachable. ---- */
  run_blob(reinterpret_cast<const unsigned char *>(data), (unsigned int)size);

  /* ---- EXPLORE H2: build a Canon MakerNote container and splice fuzzer-
   * controlled count/offset/size fields so exif_mnote_data_canon_load sees
   * values that may violate the "count/offsets stay within buf_size"
   * assumption. ----
   *
   * Layout we emit:
   *   "Exif\0\0"                     (6)  EXIF header
   *   TIFF: "II" 0x2a 0x0000 0008    (8)  little-endian, IFD0 @ offset 8
   *   IFD0: count=2
   *     entry MAKE  (0x010F) ASCII  = "Canon\0" (inline within blob)
   *     entry MNOTE (0x927C) UNDEF  pointing at a Canon-style IFD
   *   IFD0 next = 0
   *   MAKE string
   *   MakerNote body (Canon IFD): short count then 12-byte entries
   */

  /* Carve controlling fields from the fuzz bytes. */
  uint16_t mn_count = 0;
  uint32_t entry_tag = 0, entry_fmt = 0, entry_comp = 0, entry_valoff = 0;
  if (size >= 2)  mn_count  = (uint16_t)(data[0] | (data[1] << 8));
  if (size >= 6)  entry_tag = (uint16_t)(data[2] | (data[3] << 8));
  if (size >= 6)  entry_fmt = (uint16_t)(data[4] | (data[5] << 8));
  if (size >= 10) entry_comp = (uint32_t)(data[6] | (data[7] << 8) | (data[8] << 16) | (data[9] << 24));
  if (size >= 14) entry_valoff = (uint32_t)(data[10] | (data[11] << 8) | (data[12] << 16) | (data[13] << 24));

  /* Trailer: remaining fuzz bytes become MakerNote payload so per-entry
   * data copies have variable-length backing (or not). */
  const uint8_t *tail = (size > 14) ? data + 14 : data;
  size_t tail_len = (size > 14) ? size - 14 : 0;
  if (tail_len > 4096) tail_len = 4096;

  /* Assemble. */
  unsigned char hdr[6] = { 'E','x','i','f', 0, 0 };

  /* TIFF section begins here; all offsets inside MakerNote are relative to
   * this TIFF start per libexif's offset_mnote handling. */
  const uint32_t make_str_len = 6; /* "Canon\0" */

  /* We'll build into a growable buffer. */
  size_t cap = 6 + 8 + 2 + 12 * 2 + 4 + make_str_len + 2 + tail_len + 64;
  unsigned char *blob = (unsigned char *)malloc(cap);
  if (!blob) return 0;
  memset(blob, 0, cap);

  size_t p = 0;
  memcpy(blob + p, hdr, 6); p += 6;          /* EXIF header */
  size_t tiff = p;                            /* TIFF start */

  memcpy(blob + p, "II", 2); p += 2;
  put16(blob + p, 0x002a); p += 2;
  put32(blob + p, 8); p += 4;                 /* IFD0 at TIFF-offset 8 */

  /* IFD0 */
  size_t ifd0 = p;
  put16(blob + p, 2); p += 2;                 /* 2 entries */

  /* We need to place variable sections after the IFD0 body; compute offsets
   * now. IFD0 body = 2 bytes count + 24 bytes entries + 4 bytes next = 30. */
  size_t ifd0_body_end = ifd0 + 2 + 12 * 2 + 4;
  uint32_t make_off  = (uint32_t)(ifd0_body_end - tiff);           /* MAKE string */
  size_t make_pos    = tiff + make_off;
  uint32_t mnote_off = (uint32_t)(make_off + make_str_len);        /* MakerNote body */
  size_t mnote_pos   = tiff + mnote_off;

  /* MakerNote body size: short count (2) + tail. */
  uint32_t mnote_body_len = (uint32_t)(2 + tail_len);

  /* Entry 1: MAKE (0x010F), ASCII (fmt 2), components = make_str_len,
   * value offset -> make string. */
  put16(blob + p, 0x010F); put16(blob + p + 2, 2);
  put32(blob + p + 4, make_str_len); put32(blob + p + 8, make_off);
  p += 12;

  /* Entry 2: MakerNote (0x927C), UNDEFINED (fmt 7), components = body len,
   * value offset -> MakerNote body. */
  put16(blob + p, 0x927C); put16(blob + p + 2, 7);
  put32(blob + p + 4, mnote_body_len); put32(blob + p + 8, mnote_off);
  p += 12;

  put32(blob + p, 0); p += 4;                 /* IFD0 next = 0 */

  /* MAKE string "Canon\0" so canon_identify matches. */
  if (make_pos + make_str_len <= cap) {
    memcpy(blob + make_pos, "Canon", 5);
    blob[make_pos + 5] = 0;
  }

  /* MakerNote body: fuzzer-controlled Canon IFD.
   * First a short tag count (fuzzer-owned), then one 12-byte entry whose
   * tag/format/components/valueoffset are fuzzer-owned, then the tail. */
  if (mnote_pos + 2 <= cap) {
    put16(blob + mnote_pos, mn_count);        /* unclamped count */
    size_t q = mnote_pos + 2;
    /* Lay fuzzer-owned entry bytes (and tail) directly into the body so the
     * loader reads attacker-controlled 12-byte entries. */
    if (q + 12 <= cap) {
      put16(blob + q, (uint16_t)entry_tag);
      put16(blob + q + 2, (uint16_t)entry_fmt);
      put32(blob + q + 4, entry_comp);
      put32(blob + q + 8, entry_valoff);
      q += 12;
    }
    size_t avail = (cap > q) ? cap - q : 0;
    size_t cpy = (tail_len < avail) ? tail_len : avail;
    if (cpy) memcpy(blob + q, tail, cpy);
  }

  size_t total = mnote_pos + 2 + tail_len;
  if (total > cap) total = cap;

  run_blob(blob, (unsigned int)total);

  free(blob);
  return 0;
}