#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk all content/entries to force value formatting (consumer paths). */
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

static void run_blob(const unsigned char *d, unsigned int n) {
  ExifData *image = exif_data_new_from_data(d, n);
  if (!image) return;
  exif_data_get_mnote_data(image);
  data_dump(image);
  mnote_dump(image);
  unsigned char *sbuf = NULL;
  unsigned int ssz = 0;
  exif_data_save_data(image, &sbuf, &ssz);
  if (sbuf) free(sbuf);
  exif_data_fix(image);
  exif_data_unref(image);
}

/* Little-endian helpers for building a TIFF/EXIF container. */
static void put16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(unsigned char *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* ---- ANCHOR: feed the raw bytes exactly as the reference harness does.
     This keeps the recorded PoC a valid seed that reaches the known crash. ---- */
  run_blob(reinterpret_cast<const unsigned char *>(data), (unsigned int)size);

  /* ---- EXPLORE: construct a Pentax/Casio MakerNote container (H5) so the
     fuzzer starts inside the Pentax dialect. The fuzzer owns the marker
     ('AOC\0' / 'QVC\0'), the order bytes, the tag count and the entry
     offsets/formats; we splice fuzz bytes into those controlling fields
     without clamping them to safe values. ---- */
  if (size < 16)
    return 0;

  /* Carve controlling fields from the fuzz input. */
  const unsigned char *pl = data;
  size_t plen = size;

  uint8_t marker_sel   = pl[0];        /* chooses AOC / QVC / v1 variant */
  uint8_t order_sel    = pl[1];        /* 'II' vs 'MM' inside the marker  */
  uint16_t tcount      = (uint16_t)(pl[2] | (pl[3] << 8)); /* tag count   */
  uint16_t mnote_off   = (uint16_t)(pl[4] | (pl[5] << 8)); /* n->offset    */
  /* Per-entry controlling bytes come from the remaining payload, spliced raw. */
  const unsigned char *entbytes = pl + 6;
  size_t entlen = plen - 6;

  /*
   * Layout we emit:
   *   "Exif\0\0"                                   (6)  EXIF marker header
   *   TIFF header "II" 0x2a 0x00  IFD0off=8        (8)
   *   IFD0: count=1
   *       tag 0x927C (MakerNote), format=UNDEFINED(7),
   *       components=<mnote len>, value-offset -> mnote data
   *   next-IFD = 0
   *   MakerNote payload: variant marker + order + count + entry bytes
   */

  /* Build the MakerNote payload first. */
  unsigned char mnote[1024];
  unsigned int m = 0;

  /* Variant marker. Fuzzer-selected so AOC / QVC / v1 all reachable. */
  switch (marker_sel % 3) {
    case 0: /* Pentax/Casio AOC */
      mnote[m++] = 'A'; mnote[m++] = 'O'; mnote[m++] = 'C'; mnote[m++] = 0;
      /* order bytes inside the AOC marker (II -> v3 intel, MM -> v3 motorola) */
      if (order_sel & 1) { mnote[m++] = 'I'; mnote[m++] = 'I'; }
      else               { mnote[m++] = 'M'; mnote[m++] = 'M'; }
      break;
    case 1: /* Casio QVC */
      mnote[m++] = 'Q'; mnote[m++] = 'V'; mnote[m++] = 'C'; mnote[m++] = 0;
      mnote[m++] = 0; mnote[m++] = 0;
      break;
    default: /* v1 (no recognised marker) */
      mnote[m++] = 0x00; mnote[m++] = 0x1b;
      mnote[m++] = 0x00; mnote[m++] = 0x00;
      mnote[m++] = 0x00; mnote[m++] = 0x00;
      break;
  }

  /* Tag count (fuzzer owns this; do NOT clamp). */
  put16(mnote + m, tcount); m += 2;

  /* Entry data: splice raw fuzz bytes. Each Pentax entry is 12 bytes
   * (tag:2 fmt:2 comps:4 valoff:4). We fill whatever we can. */
  while (m < sizeof(mnote) && (unsigned int)(m - 0) < sizeof(mnote)) {
    size_t avail = sizeof(mnote) - m;
    size_t take = entlen;
    if (take > avail) take = avail;
    if (take == 0) break;
    memcpy(mnote + m, entbytes, take);
    m += (unsigned int)take;
    break;
  }
  unsigned int mnote_len = m;

  /* Now assemble the full container. */
  unsigned char out[4096];
  unsigned int p = 0;

  /* EXIF header */
  memcpy(out + p, "Exif\0\0", 6); p += 6;

  unsigned int tiff_start = p;          /* TIFF base, order-reference 0 */

  /* TIFF header (Intel) */
  out[p++] = 'I'; out[p++] = 'I';
  put16(out + p, 0x002a); p += 2;
  put32(out + p, 8); p += 4;            /* IFD0 at offset 8 from TIFF start */

  /* IFD0: 1 entry */
  put16(out + p, 1); p += 2;

  /* reserve where the MakerNote value lives: after IFD0 (12 bytes entry + 4
   * next-ifd) => data region. Compute value offset relative to TIFF start. */
  unsigned int ifd_entry_pos = p;       /* the single 12-byte entry */
  p += 12;                              /* entry placeholder */
  put32(out + p, 0); p += 4;            /* next IFD = 0 */

  unsigned int mnote_data_pos = p;      /* where MakerNote bytes go */
  unsigned int mnote_value_off = mnote_data_pos - tiff_start;

  /* Fill the IFD0 entry now that we know the value offset. */
  put16(out + ifd_entry_pos + 0, 0x927C);          /* MakerNote tag */
  put16(out + ifd_entry_pos + 2, 7);               /* UNDEFINED */
  put32(out + ifd_entry_pos + 4, mnote_len);       /* components = byte count */
  put32(out + ifd_entry_pos + 8, mnote_value_off); /* value offset */

  /* Copy the MakerNote payload. */
  if (p + mnote_len > sizeof(out))
    return 0;
  memcpy(out + p, mnote, mnote_len);
  p += mnote_len;

  /* mnote_off is a fuzzer-controlled field that influences the internal
   * data->priv->offset_mnote -> n->offset relationship. We cannot set it
   * directly via public API during load, but varying the MakerNote value
   * offset pushes the parsed start, exercising the datao = 6+n->offset
   * assumption. Nudge the value offset by the fuzzed low bits (bounded so
   * it stays a plausible-but-possibly-out-of-range offset the loader trusts). */
  if (mnote_off & 1) {
    /* Re-point the MakerNote value offset deeper to let n->offset grow,
     * letting datao = 6 + n->offset approach / exceed buf_size. */
    unsigned int skew = (mnote_off >> 1) & 0x3f;
    put32(out + ifd_entry_pos + 8, mnote_value_off + skew);
  }

  run_blob(out, p);

  return 0;
}