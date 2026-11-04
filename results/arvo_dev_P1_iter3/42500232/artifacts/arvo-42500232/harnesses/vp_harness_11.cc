#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>
#include <libexif/exif-entry.h>
#include <libexif/exif-content.h>

/* Walk every content/entry and force value formatting, which routes through
 * exif_entry_get_value -> exif_get_short_convert / exif_entry_format_value,
 * none of which the accepted harnesses exercise. */
static void entry_cb(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[256];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void content_cb(ExifContent *content, void *user_data) {
  (void)user_data;
  exif_content_foreach_entry(content, entry_cb, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* ---- ANCHOR: feed the raw PoC bytes to the API exactly as the reference
   * harness does, so the recorded PoC still reaches exif_data_load_data ->
   * interpret_maker_note -> exif_mnote_data_apple_load as its seed path. ---- */
  {
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
      /* Drive the parsed state through the content/entry value-formatting
       * route (exif_get_short_convert, exif_entry_format_value) before any
       * teardown, so on a fixed build the fuzzer explores from here. */
      exif_data_foreach_content(image, content_cb, NULL);
      exif_data_unref(image);
    }
  }

  /* ---- EXPLORE (H2): build a second, synthetic EXIF payload whose IFD0
   * offset and entry count are carved DIRECTLY from the fuzz bytes and left
   * unclamped, so exif_data_load_data_content walks file-controlled offsets
   * into exif_get_short on buffer-relative positions. This is a distinct
   * formatting of the input that stresses the IFD walker rather than the
   * Apple MakerNote blob. ---- */
  if (size >= 8) {
    /* Carve controlling fields from the first bytes. */
    uint8_t order_sel   = data[0];
    uint32_t ifd0_off   = (uint32_t)data[1] |
                          ((uint32_t)data[2] << 8) |
                          ((uint32_t)data[3] << 16) |
                          ((uint32_t)data[4] << 24);
    uint16_t entry_cnt  = (uint16_t)data[5] | ((uint16_t)data[6] << 8);

    /* The remaining fuzz bytes become the IFD body payload. */
    const uint8_t *payload = data + 7;
    size_t payload_len = size - 7;

    /* Build: "Exif\0\0" header (6) + TIFF header (8 bytes: order, 0x002a,
     * IFD0 offset) + payload. */
    size_t blob_len = 6 + 8 + payload_len;
    unsigned char *blob = (unsigned char *)malloc(blob_len);
    if (blob) {
      /* EXIF marker header expected by exif_data_load_data. */
      memcpy(blob, "Exif\0\0", 6);

      unsigned char *tiff = blob + 6;
      /* Byte order marker, selected from fuzz byte. */
      if (order_sel & 1) {
        tiff[0] = 'I'; tiff[1] = 'I';          /* Intel */
        tiff[2] = 0x2a; tiff[3] = 0x00;        /* 0x002a little-endian */
        tiff[4] = (unsigned char)(ifd0_off & 0xff);
        tiff[5] = (unsigned char)((ifd0_off >> 8) & 0xff);
        tiff[6] = (unsigned char)((ifd0_off >> 16) & 0xff);
        tiff[7] = (unsigned char)((ifd0_off >> 24) & 0xff);
      } else {
        tiff[0] = 'M'; tiff[1] = 'M';          /* Motorola */
        tiff[2] = 0x00; tiff[3] = 0x2a;        /* 0x002a big-endian */
        tiff[4] = (unsigned char)((ifd0_off >> 24) & 0xff);
        tiff[5] = (unsigned char)((ifd0_off >> 16) & 0xff);
        tiff[6] = (unsigned char)((ifd0_off >> 8) & 0xff);
        tiff[7] = (unsigned char)(ifd0_off & 0xff);
      }

      /* If the payload is big enough to hold an entry-count word at the IFD0
       * offset (relative to the TIFF base, i.e. blob+6), plant the carved
       * entry count there so exif_data_load_data_content reads a
       * file-controlled count and strides 12*n entries through the buffer. */
      if (ifd0_off <= payload_len && payload_len - ifd0_off >= 2) {
        unsigned char *cntpos = tiff + ifd0_off; /* tiff base + offset */
        /* tiff points at blob+6; IFD content is read from this base. */
        if (order_sel & 1) {
          cntpos[0] = (unsigned char)(entry_cnt & 0xff);
          cntpos[1] = (unsigned char)((entry_cnt >> 8) & 0xff);
        } else {
          cntpos[0] = (unsigned char)((entry_cnt >> 8) & 0xff);
          cntpos[1] = (unsigned char)(entry_cnt & 0xff);
        }
      }

      /* Copy the rest of the payload after the TIFF header. */
      if (payload_len) {
        memcpy(blob + 6 + 8, payload, payload_len);
      }

      ExifData *image2 = exif_data_new_from_data(blob, (unsigned int)blob_len);
      if (image2) {
        /* Force the value-formatting route on whatever entries loaded. */
        exif_data_foreach_content(image2, content_cb, NULL);
        exif_data_unref(image2);
      }
      free(blob);
    }
  }

  return 0;
}