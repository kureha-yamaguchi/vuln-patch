#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk every entry so content-parser output gets stringified (drives
 * exif_entry_get_value -> exif_entry_format_value -> exif_get_short/sshort). */
static void dump_value(ExifEntry *entry, void *user_data) {
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *user_data) {
  exif_content_foreach_entry(content, dump_value, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  /* ------------------------------------------------------------------
   * ANCHOR: feed the raw bytes to exif_data_new_from_data exactly like
   * the reference harness, so the recorded PoC still reaches the known
   * maker-note crash site unchanged.
   * ------------------------------------------------------------------ */
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    exif_data_get_mnote_data(image);
    exif_data_foreach_content(image, data_func, NULL);
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
      int num = exif_mnote_data_count(mn);
      for (int i = 0; i < num; ++i) {
        char buf[1024];
        exif_mnote_data_get_value(mn, i, buf, sizeof(buf));
      }
    }
    exif_data_unref(image);
  }

  /* ------------------------------------------------------------------
   * NEW ROUTE (H4): build a standard TIFF/EXIF container in-harness with
   * an IFD0 whose per-entry fields are carved from the fuzz bytes, and
   * push it through the STREAMING loader (exif_loader_write /
   * exif_loader_get_data) -- a public entry point not exercised by any
   * accepted harness in this set. This drives exif_data_load_data ->
   * exif_data_load_data_content on a differently shaped IFD, where the
   * same "trust the file-controlled offset/count" assumption lives.
   * ------------------------------------------------------------------ */
  if (size >= 10) {
    /* Fuzzer owns: byte order marker, IFD0 offset, entry count, and for
     * entry 0 the tag/format/count/value-offset fields. We give the
     * fuzzer the whole range of these -- no clamping. */
    const uint8_t *p = data;

    /* order marker: low bit of first byte picks II vs MM */
    int intel = (p[0] & 1);

    uint16_t num_entries = (uint16_t)(((uint16_t)p[1] << 8) | p[2]);
    uint32_t ifd0_off    = (uint32_t)(((uint32_t)p[3] << 24) |
                                      ((uint32_t)p[4] << 16) |
                                      ((uint32_t)p[5] << 8)  |
                                      (uint32_t)p[6]);
    uint16_t e_tag    = (uint16_t)(((uint16_t)p[7] << 8) | p[8]);
    uint16_t e_fmt    = (uint16_t)(p[9]);
    uint32_t e_count  = (size >= 14)
                          ? (uint32_t)(((uint32_t)p[10] << 24) |
                                       ((uint32_t)p[11] << 16) |
                                       ((uint32_t)p[12] << 8)  |
                                       (uint32_t)p[13])
                          : (uint32_t)size;
    uint32_t e_valoff = (size >= 18)
                          ? (uint32_t)(((uint32_t)p[14] << 24) |
                                       ((uint32_t)p[15] << 16) |
                                       ((uint32_t)p[16] << 8)  |
                                       (uint32_t)p[17])
                          : 0u;

    /* Build: "Exif\0\0" + TIFF header + IFD0. Keep it small & fixed-ish
     * so the loader reaches content parsing quickly. */
    unsigned char hdr[6] = {0x45, 0x78, 0x69, 0x66, 0x00, 0x00}; /* Exif\0\0 */

    /* TIFF block starts at tiff[0] (= d+6 in the parser). */
    size_t tiff_cap = 64;
    size_t total    = sizeof(hdr) + tiff_cap;
    unsigned char *msg = (unsigned char *)malloc(total);
    if (msg) {
      memset(msg, 0, total);
      memcpy(msg, hdr, sizeof(hdr));
      unsigned char *t = msg + sizeof(hdr);

      /* Byte order marker */
      if (intel) { t[0] = 'I'; t[1] = 'I'; } else { t[0] = 'M'; t[1] = 'M'; }

      /* Magic 0x002a */
      if (intel) { t[2] = 0x2a; t[3] = 0x00; }
      else       { t[2] = 0x00; t[3] = 0x2a; }

      /* IFD0 offset (fuzzer-controlled, tcount-like trust target) */
      if (intel) {
        t[4] = (unsigned char)(ifd0_off & 0xff);
        t[5] = (unsigned char)((ifd0_off >> 8) & 0xff);
        t[6] = (unsigned char)((ifd0_off >> 16) & 0xff);
        t[7] = (unsigned char)((ifd0_off >> 24) & 0xff);
      } else {
        t[4] = (unsigned char)((ifd0_off >> 24) & 0xff);
        t[5] = (unsigned char)((ifd0_off >> 16) & 0xff);
        t[6] = (unsigned char)((ifd0_off >> 8) & 0xff);
        t[7] = (unsigned char)(ifd0_off & 0xff);
      }

      /* Place a plausible IFD0 at offset 8 regardless of the declared
       * offset, so that for the common (well-formed-offset) mutations we
       * still populate an entry whose fields the fuzzer controls. */
      unsigned char *ifd = t + 8;
      size_t room = tiff_cap - 8;
      if (room >= 2 + 12 + 4) {
        /* entry count */
        if (intel) { ifd[0] = (unsigned char)(num_entries & 0xff);
                     ifd[1] = (unsigned char)((num_entries >> 8) & 0xff); }
        else       { ifd[0] = (unsigned char)((num_entries >> 8) & 0xff);
                     ifd[1] = (unsigned char)(num_entries & 0xff); }

        unsigned char *ent = ifd + 2;
        /* tag */
        if (intel) { ent[0] = (unsigned char)(e_tag & 0xff);
                     ent[1] = (unsigned char)((e_tag >> 8) & 0xff); }
        else       { ent[0] = (unsigned char)((e_tag >> 8) & 0xff);
                     ent[1] = (unsigned char)(e_tag & 0xff); }
        /* format */
        if (intel) { ent[2] = (unsigned char)(e_fmt & 0xff);
                     ent[3] = (unsigned char)((e_fmt >> 8) & 0xff); }
        else       { ent[2] = (unsigned char)((e_fmt >> 8) & 0xff);
                     ent[3] = (unsigned char)(e_fmt & 0xff); }
        /* components / count */
        if (intel) { ent[4] = (unsigned char)(e_count & 0xff);
                     ent[5] = (unsigned char)((e_count >> 8) & 0xff);
                     ent[6] = (unsigned char)((e_count >> 16) & 0xff);
                     ent[7] = (unsigned char)((e_count >> 24) & 0xff); }
        else       { ent[4] = (unsigned char)((e_count >> 24) & 0xff);
                     ent[5] = (unsigned char)((e_count >> 16) & 0xff);
                     ent[6] = (unsigned char)((e_count >> 8) & 0xff);
                     ent[7] = (unsigned char)(e_count & 0xff); }
        /* value / offset (fuzzer-controlled: drives content reader) */
        if (intel) { ent[8]  = (unsigned char)(e_valoff & 0xff);
                     ent[9]  = (unsigned char)((e_valoff >> 8) & 0xff);
                     ent[10] = (unsigned char)((e_valoff >> 16) & 0xff);
                     ent[11] = (unsigned char)((e_valoff >> 24) & 0xff); }
        else       { ent[8]  = (unsigned char)((e_valoff >> 24) & 0xff);
                     ent[9]  = (unsigned char)((e_valoff >> 16) & 0xff);
                     ent[10] = (unsigned char)((e_valoff >> 8) & 0xff);
                     ent[11] = (unsigned char)(e_valoff & 0xff); }
        /* next-IFD offset = 0 */
      }

      /* Drive through the streaming loader (new public entry point). */
      ExifLoader *loader = exif_loader_new();
      if (loader) {
        exif_loader_write(loader, msg, (unsigned int)total);
        ExifData *d2 = exif_loader_get_data(loader);
        if (d2) {
          /* Walk content so IFD-content reads get stringified. */
          exif_data_foreach_content(d2, data_func, NULL);
          exif_data_fix(d2);
          exif_data_unref(d2);
        }
        exif_loader_unref(loader);
      }

      free(msg);
    }
  }

  return 0;
}