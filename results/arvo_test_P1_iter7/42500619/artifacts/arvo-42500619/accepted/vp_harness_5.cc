#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Exercise the generic parse/dump path the reference harness uses, so the
 * recorded PoC still reaches exif_data_new_from_data -> exif_data_load_data
 * -> interpret_maker_note -> exif_mnote_data_load exactly as before. */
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

static void put16le(unsigned char *p, unsigned v) {
  p[0] = v & 0xff;
  p[1] = (v >> 8) & 0xff;
}
static void put32le(unsigned char *p, unsigned v) {
  p[0] = v & 0xff;
  p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff;
  p[3] = (v >> 24) & 0xff;
}

/*
 * Build an EXIF/TIFF container holding a single IFD0 entry whose tag is
 * EXIF_TAG_MAKER_NOTE (0x927c) and whose data is an Olympus/Nikon-style
 * MakerNote. The MakerNote header bytes make interpret_maker_note dispatch
 * to exif_mnote_data_olympus_identify / exif_mnote_data_olympus_load.
 *
 * The attacker-controlled fields (the MakerNote data offset recorded in the
 * IFD entry -> becomes n->offset, the version/order bytes, the entry count)
 * are carved from the fuzz input and NOT clamped, so olympus_load sees
 * offset/buf_size inconsistencies (H3 root cause).
 */
static ExifData *build_olympus(const uint8_t *data, size_t size) {
  /* Layout:
   *   [0..5]   "Exif\0\0"
   *   [6..]    TIFF: "II" 2a 00, IFD0 offset = 8 (relative to TIFF start)
   *   IFD0 at tiff+8: count=1, one 12-byte entry, next IFD offset=0
   *   entry.value_offset points at the MakerNote blob (relative to TIFF start)
   *   MakerNote blob: vendor header + fuzz-controlled bytes
   */
  unsigned carve = 0;
  auto take8 = [&](uint8_t def) -> uint8_t {
    if (carve < size) return data[carve++];
    return def;
  };

  /* Vendor header selection from a carved byte. */
  uint8_t vendor_sel = take8(0);
  const unsigned char *hdr;
  unsigned hdr_len;
  static const unsigned char olymp[] = {'O','L','Y','M','P','\0'};
  static const unsigned char sanyo[] = {'S','A','N','Y','O','\0'};
  static const unsigned char epson[] = {'E','P','S','O','N','\0'};
  static const unsigned char nikon[] = {'N','i','k','o','n','\0'};
  switch (vendor_sel & 3) {
    case 0: hdr = olymp; hdr_len = 6; break;
    case 1: hdr = sanyo; hdr_len = 6; break;
    case 2: hdr = epson; hdr_len = 6; break;
    default: hdr = nikon; hdr_len = 6; break;
  }

  /* Version/order byte + entry count come from the fuzzer. */
  uint8_t ver_lo = take8(1);   /* lands at o2+6: picks intel order in v1 */
  uint8_t ver_hi = take8(0);   /* lands at o2+7 */
  uint8_t ent_lo = take8(1);
  uint8_t ent_hi = take8(0);

  /* Attacker-controlled MakerNote data offset (-> n->offset via IFD parse). */
  uint32_t mn_entry_offset = 0;
  for (int i = 0; i < 4; ++i)
    mn_entry_offset |= ((uint32_t)take8(0)) << (8 * i);

  /* MakerNote payload: header + a couple of structural bytes + remaining
   * fuzz bytes as entry area, so the olympus loader walks into it. */
  unsigned char payload[512];
  unsigned pl = 0;
  memcpy(payload + pl, hdr, hdr_len);
  pl += hdr_len;
  payload[pl++] = ver_lo;
  payload[pl++] = ver_hi;
  payload[pl++] = ent_lo;
  payload[pl++] = ent_hi;
  while (pl < sizeof(payload) && carve < size) {
    payload[pl++] = data[carve++];
  }
  /* pad to a minimal size so olympus_identify has room */
  while (pl < 64) payload[pl++] = 0;
  unsigned mn_size = pl;

  /* Assemble the TIFF buffer. */
  /* TIFF header (8) + IFD0 (2 + 12 + 4) = 26 bytes before MakerNote blob. */
  unsigned tiff_ifd0_off = 8;
  unsigned ifd0_abs = tiff_ifd0_off;            /* relative to tiff start */
  unsigned entry_abs = ifd0_abs + 2;            /* entry bytes */
  unsigned next_abs = entry_abs + 12;           /* next IFD offset field */
  unsigned mn_abs = next_abs + 4;               /* MakerNote blob location */

  unsigned tiff_size = mn_abs + mn_size;
  unsigned total = 6 + tiff_size;
  if (total > 4096) return NULL;

  unsigned char *buf = (unsigned char *)malloc(total);
  if (!buf) return NULL;
  memset(buf, 0, total);

  /* Exif header */
  memcpy(buf, "Exif\0\0", 6);
  unsigned char *tiff = buf + 6;

  /* TIFF header: II 2a 00, IFD0 offset */
  tiff[0] = 'I'; tiff[1] = 'I';
  put16le(tiff + 2, 0x002a);
  put32le(tiff + 4, tiff_ifd0_off);

  /* IFD0 */
  put16le(tiff + ifd0_abs, 1);  /* one entry */

  unsigned char *ent = tiff + entry_abs;
  put16le(ent + 0, 0x927c);      /* EXIF_TAG_MAKER_NOTE */
  put16le(ent + 2, 7);           /* format UNDEFINED */
  put32le(ent + 4, mn_size);     /* components / byte count */

  /* value_offset: where the library reads the MakerNote from. We point it at
   * our blob so the entry data is well-formed, but the *n->offset* that gets
   * forwarded to the loader is derived from this and may be mutated by the
   * fuzzer through mn_entry_offset: XOR it in so the fuzzer can steer it
   * without destroying the structural pointer most of the time. */
  unsigned value_off = mn_abs;
  if (mn_entry_offset) {
    /* Occasionally let the fuzzer fully control the offset to violate the
     * offset-vs-buffer assumption. */
    if ((vendor_sel & 0x80)) {
      value_off = mn_entry_offset;  /* unclamped: may point past buffer */
    }
  }
  put32le(ent + 8, value_off);

  /* next IFD offset = 0 */
  put32le(tiff + next_abs, 0);

  /* MakerNote blob */
  memcpy(tiff + mn_abs, payload, mn_size);

  ExifData *ed = exif_data_new_from_data(buf, total);
  free(buf);
  return ed;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  /* ---- Route 1: NEW. Build an Olympus/Nikon MakerNote container from the
   * fuzz bytes and drive it in via the exif_loader public entry point
   * (exif_loader_write / exif_loader_get_data), which no accepted harness
   * uses. This reaches exif_data_load_data -> interpret_maker_note ->
   * exif_mnote_data_olympus_load with an attacker-chosen n->offset. ---- */
  if (size >= 4) {
    /* First build the olympus container and feed it through the loader. */
    /* Reconstruct the same container bytes to feed the loader streaming API. */
    /* We re-run build logic but need the raw buffer; simplest is to build
     * via exif_data_new_from_data (covered below) AND separately stream a
     * fixed olympus skeleton through the loader to exercise it. */

    ExifLoader *loader = exif_loader_new();
    if (loader) {
      /* Build a minimal olympus EXIF/TIFF buffer here for the loader route. */
      unsigned carve = 0;
      auto tk = [&](uint8_t def) -> uint8_t {
        if (carve < size) return data[carve++];
        return def;
      };
      uint8_t vsel = tk(0);
      const unsigned char *hdr;
      static const unsigned char olymp[] = {'O','L','Y','M','P','\0'};
      static const unsigned char nikon[] = {'N','i','k','o','n','\0'};
      hdr = (vsel & 1) ? nikon : olymp;

      uint8_t vlo = tk(1), vhi = tk(0), elo = tk(1), ehi = tk(0);
      uint32_t mnoff = 0;
      for (int i = 0; i < 4; ++i) mnoff |= ((uint32_t)tk(0)) << (8 * i);

      unsigned char payload[256];
      unsigned pl = 0;
      memcpy(payload, hdr, 6); pl = 6;
      payload[pl++] = vlo; payload[pl++] = vhi;
      payload[pl++] = elo; payload[pl++] = ehi;
      while (pl < sizeof(payload) && carve < size) payload[pl++] = data[carve++];
      while (pl < 48) payload[pl++] = 0;
      unsigned mn_size = pl;

      unsigned ifd0_abs = 8, entry_abs = 10, next_abs = 22, mn_abs = 26;
      unsigned tiff_size = mn_abs + mn_size;
      unsigned total = 6 + tiff_size;
      if (total <= 2048) {
        unsigned char *buf = (unsigned char *)malloc(total);
        if (buf) {
          memset(buf, 0, total);
          memcpy(buf, "Exif\0\0", 6);
          unsigned char *t = buf + 6;
          t[0] = 'I'; t[1] = 'I';
          put16le(t + 2, 0x002a);
          put32le(t + 4, 8);
          put16le(t + ifd0_abs, 1);
          unsigned char *ent = t + entry_abs;
          put16le(ent + 0, 0x927c);
          put16le(ent + 2, 7);
          put32le(ent + 4, mn_size);
          unsigned value_off = (vsel & 0x80) ? mnoff : mn_abs; /* unclamped */
          put32le(ent + 8, value_off);
          put32le(t + next_abs, 0);
          memcpy(t + mn_abs, payload, mn_size);

          exif_loader_write(loader, buf, (unsigned int)total);
          ExifData *led = exif_loader_get_data(loader);
          if (led) {
            exif_data_get_mnote_data(led);
            mnote_dump(led);
            data_dump(led);
            exif_data_unref(led);
          }
          free(buf);
        }
      }
      exif_loader_unref(loader);
    }
  }

  /* ---- Route 2: NEW. Build the olympus container and parse via
   * exif_data_new_from_data, exercising the olympus loader through the
   * in-memory API with an attacker-chosen offset. ---- */
  {
    ExifData *oed = build_olympus(data, size);
    if (oed) {
      exif_data_get_mnote_data(oed);
      mnote_dump(oed);
      data_dump(oed);
      exif_data_unref(oed);
    }
  }

  /* ---- Anchor: EXACT reference-harness byte-to-API mapping, so the recorded
   * Apple-iOS PoC still crashes the vulnerable build at the known site. ---- */
  ExifData *image = exif_data_new_from_data(data, size);
  if (image) {
    exif_data_get_mnote_data(image);
    data_dump(image);
    mnote_dump(image);
    unsigned char *obuf = NULL;
    unsigned int osz = 0;
    exif_data_save_data(image, &obuf, &osz);
    free(obuf);
    exif_data_fix(image);
    exif_data_unref(image);
  }

  return 0;
}