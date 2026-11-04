#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk the mnote/content like the reference harness does, so the parsed
   state is actually exercised on the fixed build. */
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

static void exercise(ExifData *image) {
  if (!image) return;
  exif_data_get_mnote_data(image);
  data_dump(image);
  mnote_dump(image);
  unsigned char *sbuf = NULL;
  unsigned int ssz = 0;
  exif_data_save_data(image, &sbuf, &ssz);
  free(sbuf);
  exif_data_fix(image);
  exif_data_unref(image);
}

/* Little helpers to write big/little-endian shorts/longs. */
static void put16_le(unsigned char *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32_le(unsigned char *p, uint32_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff; }

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  /* ------------------------------------------------------------------
   * ANCHOR: feed the recorded PoC bytes to the API exactly as the
   * reference harness does. This keeps the seed crashing at the known
   * site on the vulnerable build (same byte-to-API mapping, no prefix
   * consumed, no re-encoding).
   * ------------------------------------------------------------------ */
  {
    ExifData *image = exif_data_new_from_data(data, size);
    exercise(image);
  }

  /* ------------------------------------------------------------------
   * EXPLORE (H2): synthesise an Apple-iOS MakerNote container with the
   * INNER byte order forced to Motorola ('MM'), and drive the fuzzer's
   * choice of offset_mnote and tcount into exif_mnote_data_apple_load
   * through a DIFFERENT public entry point: the ExifLoader streaming
   * API (exif_loader_write / exif_loader_get_data).
   *
   * We carve the controlling fields from the fuzz bytes and give the
   * fuzzer the full range (no clamping to "safe" values) so that
   * d->offset (offset_mnote) and tcount can run past buf_size.
   * ------------------------------------------------------------------ */
  if (size >= 4) {
    /* Carve the controlling fields. */
    uint16_t makernote_ifd_offset = (uint16_t)((data[0] << 8) | data[1]); /* IFD entry data offset of the MakerNote tag -> offset_mnote */
    uint16_t tcount               = (uint16_t)((data[2] << 8) | data[3]); /* inner tag count, read MM-style */

    /* Build a TIFF/EXIF container:
     *   [0..5]   "Exif\0\0"
     *   [6..]    TIFF header: "II" 0x2a 0x00, IFD0 offset = 8
     *   IFD0: 1 entry = MakerNote (tag 0x927c), format UNDEFINED(7),
     *         count = N, value-offset = <makernote_ifd_offset>
     *   MakerNote body: "Apple iOS\0\0\0" + inner header with 'MM' at [12..13]
     *
     * offset_mnote is derived from the MakerNote tag's value offset, so
     * we steer it via makernote_ifd_offset. The inner apple loader then
     * computes ofs = d->offset + 6 and reads buf[ofs+12..15] -> OOB when
     * offset is large, selecting the MOTOROLA switch arm of
     * exif_get_sshort. */

    /* Lay out the MakerNote body. We give it a modest fixed payload and
     * let the fuzzer-controlled offset/tcount do the violating. */
    const char apple_sig[] = "Apple iOS\0\0"; /* 11 bytes incl trailing */
    const unsigned mn_sig_len = 11;           /* "Apple iOS\0" + padding */

    /* Inner MakerNote structure that apple_load inspects at ofs = off+6:
     *   bytes [off+6 .. ] begin the "interesting data"
     *   apple_load reads buf[ofs+12],[ofs+13] (byte order 'MM')
     *   and exif_get_short(buf+ofs+14) = inner tcount.
     * We place a small valid inner block so a *well-behaved* offset=0
     * run parses the MM order, while a mutated large offset overruns. */

    /* MakerNote total body: signature + 16-byte header + room for tags */
    unsigned mn_header = 16;
    unsigned mn_tag_bytes = (unsigned)tcount * 6u;   /* bounded by uint16 */
    if (mn_tag_bytes > 4096) mn_tag_bytes = 4096;    /* keep per-input work small */
    unsigned mn_body_len = mn_sig_len + mn_header + mn_tag_bytes + 8;

    /* IFD0: 2-byte count + N*12 entry + 4-byte next-IFD */
    unsigned ifd_entries = 1;
    unsigned ifd_len = 2 + ifd_entries * 12 + 4;

    unsigned tiff_off = 6;           /* where TIFF header starts */
    unsigned ifd0_abs = tiff_off + 8;/* IFD0 at TIFF+8 */
    unsigned mn_abs    = ifd0_abs + ifd_len; /* MakerNote body placed after IFD0 */

    unsigned total = mn_abs + mn_body_len + 16;
    if (total < 0x20000) {
      unsigned char *b = (unsigned char *)calloc(1, total);
      if (b) {
        /* "Exif\0\0" */
        memcpy(b, "Exif\0\0", 6);
        /* TIFF header: Intel outer order */
        memcpy(b + tiff_off, "II", 2);
        b[tiff_off + 2] = 0x2a; b[tiff_off + 3] = 0x00;
        put32_le(b + tiff_off + 4, 8);          /* IFD0 offset (TIFF-relative) */

        /* IFD0 */
        put16_le(b + ifd0_abs, (uint16_t)ifd_entries);
        unsigned e = ifd0_abs + 2;
        /* MakerNote entry: tag 0x927c, format 7 (UNDEFINED), count, offset */
        put16_le(b + e + 0, 0x927c);            /* EXIF_TAG_MAKER_NOTE */
        put16_le(b + e + 2, 7);                 /* UNDEFINED */
        /* components / count of the maker note data (bytes) */
        put32_le(b + e + 4, mn_body_len);
        /* value offset (TIFF-relative) -> drives offset_mnote */
        /* mn_abs is absolute in b; TIFF-relative is mn_abs - tiff_off */
        {
          uint32_t mn_tiff_rel = (uint32_t)(mn_abs - tiff_off);
          /* Splice the fuzzer-controlled offset into the low bits so the
             fuzzer owns offset_mnote; give full range by XOR-mixing. */
          uint32_t voff = mn_tiff_rel ^ ((uint32_t)makernote_ifd_offset);
          put32_le(b + e + 8, voff);
        }
        /* next IFD = 0 */
        put32_le(b + ifd0_abs + 2 + ifd_entries * 12, 0);

        /* MakerNote body */
        memcpy(b + mn_abs, apple_sig, mn_sig_len);
        /* Inner header the apple loader reads at ofs = d->offset + 6.
           When offset_mnote resolves cleanly, ofs points into this body;
           set the order bytes to 'MM' at [12..13] of the interesting data
           and a fuzzer-controlled tcount at [14..15] (big-endian). */
        {
          unsigned ih = mn_abs + mn_sig_len; /* start of 16-byte header */
          /* bytes [ih+12]=='M', [ih+13]=='M' select MOTOROLA */
          if (ih + 16 <= total) {
            b[ih + 12] = 'M';
            b[ih + 13] = 'M';
            /* inner tcount read big-endian (MM) */
            b[ih + 14] = (unsigned char)((tcount >> 8) & 0xff);
            b[ih + 15] = (unsigned char)(tcount & 0xff);
          }
        }

        /* Drive through the ExifLoader streaming entry point (a route no
           accepted harness uses for THIS region): write in two chunks to
           exercise the accumulating buffer, then parse. */
        ExifLoader *loader = exif_loader_new();
        if (loader) {
          unsigned half = total / 2;
          exif_loader_write(loader, b, half);
          exif_loader_write(loader, b + half, total - half);
          ExifData *image2 = exif_loader_get_data(loader);
          exif_loader_unref(loader);
          exercise(image2);
        }

        free(b);
      }
    }
  }

  return 0;
}