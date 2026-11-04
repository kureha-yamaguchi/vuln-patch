#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-content.h>
#include <libexif/exif-entry.h>
#include <libexif/exif-utils.h>

/* Walk every content/entry and force value formatting (reaches
 * exif_entry_format_value / exif_get_short_convert / exif_get_rational). */
static void entry_cb(ExifEntry *entry, void *user_data) {
  (void)user_data;
  if (!entry) return;
  char buf[256];
  /* exif_entry_get_value is uncovered via this route and funnels into the
   * format-value machinery that calls exif_get_sshort on entry buffers. */
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void content_cb(ExifContent *content, void *user_data) {
  (void)user_data;
  if (!content) return;
  exif_content_foreach_entry(content, entry_cb, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  /* -------------------------------------------------------------------
   * ROUTE A (exploration, H2): drive the IFD walker exif_data_load_data_content
   * with an independently-carved EXIF payload whose IFD0 offset and entry
   * count are taken directly from the fuzz bytes, unclamped, so the computed
   * exif_get_short reads can run past ds.  We build a minimal but valid EXIF
   * header and let the file-controlled offset/count violate the "offsets stay
   * within ds" assumption that exif_data_load_data_content makes.
   *
   * This runs FIRST so that on the fixed build (where the known crash is gone)
   * the fuzzer still explores this distinct route, and it reaches the region
   * through exif_data_get_byte_order (uncovered) plus the value-format path.
   * ------------------------------------------------------------------- */
  if (size >= 8) {
    /* Carve controlling fields. */
    uint8_t order_sel   = data[0];
    uint32_t ifd0_off   = (uint32_t)data[1] |
                          ((uint32_t)data[2] << 8) |
                          ((uint32_t)data[3] << 16) |
                          ((uint32_t)data[4] << 24);
    uint16_t entries    = (uint16_t)data[5] | ((uint16_t)data[6] << 8);

    /* Build a synthetic EXIF blob: "Exif\0\0" + TIFF header + payload taken
     * from the remainder of the fuzz input. Keep it small so the carved
     * offset/count genuinely exceed ds in many mutations. */
    size_t tail = size - 7;
    size_t cap  = 6 /*Exif\0\0*/ + 8 /*tiff hdr*/ + 2 /*entry count*/ + tail;
    unsigned char *blob = (unsigned char *)malloc(cap);
    if (blob) {
      size_t p = 0;
      memcpy(blob + p, "Exif\0\0", 6); p += 6;
      /* TIFF header */
      if (order_sel & 1) { blob[p] = 'I'; blob[p+1] = 'I'; }
      else               { blob[p] = 'M'; blob[p+1] = 'M'; }
      /* magic 0x002A in selected order */
      if (order_sel & 1) { blob[p+2] = 0x2a; blob[p+3] = 0x00; }
      else               { blob[p+2] = 0x00; blob[p+3] = 0x2a; }
      /* IFD0 offset (4 bytes) — file-controlled, unclamped */
      if (order_sel & 1) {
        blob[p+4] = (unsigned char)(ifd0_off & 0xff);
        blob[p+5] = (unsigned char)((ifd0_off >> 8) & 0xff);
        blob[p+6] = (unsigned char)((ifd0_off >> 16) & 0xff);
        blob[p+7] = (unsigned char)((ifd0_off >> 24) & 0xff);
      } else {
        blob[p+4] = (unsigned char)((ifd0_off >> 24) & 0xff);
        blob[p+5] = (unsigned char)((ifd0_off >> 16) & 0xff);
        blob[p+6] = (unsigned char)((ifd0_off >> 8) & 0xff);
        blob[p+7] = (unsigned char)(ifd0_off & 0xff);
      }
      p += 8;
      /* entry count at the current position (acts as IFD0 count if offset
       * happens to point here) — file-controlled, unclamped */
      if (order_sel & 1) {
        blob[p]   = (unsigned char)(entries & 0xff);
        blob[p+1] = (unsigned char)((entries >> 8) & 0xff);
      } else {
        blob[p]   = (unsigned char)((entries >> 8) & 0xff);
        blob[p+1] = (unsigned char)(entries & 0xff);
      }
      p += 2;
      /* remainder as raw IFD payload */
      memcpy(blob + p, data + 7, tail);
      p += tail;

      ExifData *ed = exif_data_new_from_data(blob, (unsigned int)p);
      if (ed) {
        /* Uncovered function: query byte order from the parsed data. */
        (void)exif_data_get_byte_order(ed);
        /* Drive the value-format path across every content/entry. */
        exif_data_foreach_content(ed, content_cb, NULL);
        exif_data_unref(ed);
      }
      free(blob);
    }
  }

  /* -------------------------------------------------------------------
   * ROUTE B (anchor): feed the ORIGINAL (data,size) to the public API
   * exactly as the reference harness does, preserving the PoC's
   * byte-to-API mapping so the recorded crash seed is valid.
   * ------------------------------------------------------------------- */
  ExifData *image = exif_data_new_from_data(data, (unsigned int)size);
  if (image) {
    /* Reach MakerNote value getters for ALL variants (Canon/Fuji/etc.),
     * which no accepted harness-covered path exercises beyond Apple. */
    ExifMnoteData *mn = exif_data_get_mnote_data(image);
    if (mn) {
      int num = exif_mnote_data_count(mn);
      for (int i = 0; i < num; ++i) {
        char vbuf[1024];
        /* mnote_*_entry_get_value siblings run here for the selected
         * MakerNote variant, exercising exif_get_sshort on component
         * buffers assumed sized to the file-provided component count. */
        exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
      }
    }
    /* Also format main IFD values. */
    exif_data_foreach_content(image, content_cb, NULL);
    exif_data_unref(image);
  }

  return 0;
}