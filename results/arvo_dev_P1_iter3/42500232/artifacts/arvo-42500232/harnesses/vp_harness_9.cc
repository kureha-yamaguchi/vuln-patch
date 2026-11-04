#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk every entry and force value formatting, which drives
 * exif_entry_format_value / exif_get_short_convert — sibling read sites
 * that trust the component count / offset fields the same way
 * exif_data_load_data_content trusts IFD offsets. */
static void format_entry(ExifEntry *entry, void *user_data) {
  (void)user_data;
  char buf[1024];
  exif_entry_get_value(entry, buf, sizeof(buf));
}

static void content_cb(ExifContent *content, void *user_data) {
  (void)user_data;
  exif_content_foreach_entry(content, format_entry, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /*
   * ANCHOR: pass bytes straight to exif_data_new_from_data the same way the
   * reference harness does, so the recorded PoC remains a valid seed.
   *
   * EXPLORE (H2): in addition, synthesize a second input in which we carve
   * the IFD0 offset (4 bytes) and the IFD entry count (2 bytes) directly
   * from the fuzz bytes and splice them into a minimal-but-valid EXIF
   * header. Those are exactly the file-controlled fields that
   * exif_data_load_data computes and hands to exif_data_load_data_content,
   * where exif_get_short reads buf-relative offsets derived from them.
   * We hand libFuzzer the FULL range of those fields (no clamping).
   */

  /* ---- 1) Direct anchor path: the exact reference mapping ---- */
  {
    ExifData *image = exif_data_new_from_data(data, size);
    if (image) {
      /* Drive the parsed EXIF content through value formatting, a route the
       * reference harness partly shares but here reached on both inputs. */
      exif_data_foreach_content(image, content_cb, NULL);
      exif_data_unref(image);
    }
  }

  /* ---- 2) Explore path: craft an EXIF payload with attacker-chosen
   *         IFD0 offset and entry count carved from the fuzz bytes. ---- */
  if (size >= 6) {
    /* Carve controlling fields from the first bytes. */
    uint8_t order_sel = data[0];
    uint32_t ifd0_offset =
        (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
        ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
    uint16_t entry_count =
        (uint16_t)(data[5] | ((size > 6 ? (uint32_t)data[6] : 0u) << 8));

    const unsigned char *payload = data + 6;
    size_t payload_len = size - 6;

    /* Assemble: "Exif\0\0" + TIFF header + payload tail.
     * We keep the TIFF byte-order mark, magic, and 4-byte IFD0 offset under
     * our control, then append the fuzz payload as the IFD body region.
     * exif_data_load_data_content will then read entries at
     * d + 6 + ifd0_offset using exif_get_short on offsets derived from
     * ifd0_offset and entry_count — exactly the H2 assumption. */
    size_t hdr = 6 /*Exif\0\0*/ + 8 /*TIFF header*/ + 2 /*entry count*/;
    size_t total = hdr + payload_len;
    unsigned char *buf = (unsigned char *)malloc(total);
    if (buf) {
      size_t p = 0;
      /* EXIF header */
      buf[p++] = 'E'; buf[p++] = 'x'; buf[p++] = 'i'; buf[p++] = 'f';
      buf[p++] = 0;   buf[p++] = 0;

      /* TIFF header: byte order */
      int intel = (order_sel & 1) == 0;
      if (intel) { buf[p++] = 'I'; buf[p++] = 'I'; }
      else       { buf[p++] = 'M'; buf[p++] = 'M'; }

      /* Magic 0x002a */
      if (intel) { buf[p++] = 0x2a; buf[p++] = 0x00; }
      else       { buf[p++] = 0x00; buf[p++] = 0x2a; }

      /* IFD0 offset (file-controlled, unclamped) */
      if (intel) {
        buf[p++] = (unsigned char)(ifd0_offset & 0xff);
        buf[p++] = (unsigned char)((ifd0_offset >> 8) & 0xff);
        buf[p++] = (unsigned char)((ifd0_offset >> 16) & 0xff);
        buf[p++] = (unsigned char)((ifd0_offset >> 24) & 0xff);
      } else {
        buf[p++] = (unsigned char)((ifd0_offset >> 24) & 0xff);
        buf[p++] = (unsigned char)((ifd0_offset >> 16) & 0xff);
        buf[p++] = (unsigned char)((ifd0_offset >> 8) & 0xff);
        buf[p++] = (unsigned char)(ifd0_offset & 0xff);
      }

      /* Entry count (file-controlled, unclamped) placed right after the
       * TIFF header; if ifd0_offset happens to point here, this is the
       * count exif_data_load_data_content reads. */
      if (intel) {
        buf[p++] = (unsigned char)(entry_count & 0xff);
        buf[p++] = (unsigned char)((entry_count >> 8) & 0xff);
      } else {
        buf[p++] = (unsigned char)((entry_count >> 8) & 0xff);
        buf[p++] = (unsigned char)(entry_count & 0xff);
      }

      /* Remaining fuzz bytes fill the IFD body / entry records. */
      if (payload_len) {
        memcpy(buf + p, payload, payload_len);
        p += payload_len;
      }

      ExifData *crafted = exif_data_new_from_data(buf, (unsigned int)total);
      if (crafted) {
        /* Exercise the walker results through value formatting again,
         * reaching exif_entry_format_value / exif_get_short_convert. */
        exif_data_foreach_content(crafted, content_cb, NULL);

        /* Also run the save path, which re-reads entry data. */
        unsigned char *out = NULL;
        unsigned int outsz = 0;
        exif_data_save_data(crafted, &out, &outsz);
        free(out);

        exif_data_fix(crafted);
        exif_data_unref(crafted);
      }
      free(buf);
    }
  }

  return 0;
}