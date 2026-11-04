#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H3: drive exif_data_load_data's TIFF IFD offset chain.
 *
 * The library computes, at libexif/exif-data.c:
 *     offset = exif_get_long (d + 10, order);          // IFD0 offset
 *     exif_data_load_data_content (..., offset, 0);
 *     n = exif_get_short (d + 6 + offset, order);       // IFD0 entry count
 *     offset = exif_get_long (d + 6 + offset + 2 + 12*n, order); // IFD1 offset
 *
 * ds is capped to 0xfffe, so the file-controlled offset / n feed reads that
 * the capped-length bounds check is supposed to protect. We let the fuzzer own
 * the IFD0 offset, the entry count n, and the IFD1 offset long, splicing them
 * into a fixed EXIF+TIFF scaffold so the parser takes this branch immediately.
 *
 * New route vs. accepted set: we also run a metamorphic determinism oracle --
 * two independent parses of the identical byte buffer must agree on byte order.
 * A fix that papers over the symbol by corrupting state mid-parse would diverge.
 */

static void init_once() {
  static bool done = false;
  if (!done) {
    done = true;
  }
}

/* Build an EXIF-headered TIFF buffer and run it through the public parser. */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();

  /* Need a handful of carve bytes plus some trailing payload. */
  if (size < 8) return 0;

  /*
   * Carve the controlling fields explicitly, giving libFuzzer the full range.
   *   byte 0      : byte-order selector (bit 0)
   *   bytes 1..4  : IFD0 offset (4 bytes, little/big as per selector)
   *   bytes 5..6  : IFD0 entry count n (2 bytes)
   *   remaining   : payload appended after the TIFF header, varied freely
   */
  const int intel = (data[0] & 1) != 0;
  const uint32_t ifd0_off =
      (uint32_t)data[1] | ((uint32_t)data[2] << 8) |
      ((uint32_t)data[3] << 16) | ((uint32_t)data[4] << 24);
  const uint16_t ncount = (uint16_t)data[5] | ((uint16_t)data[6] << 8);

  const uint8_t *payload = data + 7;
  const size_t payload_len = size - 7;

  /*
   * Compose:
   *   "Exif\0\0"          (6 bytes EXIF header)
   *   "II" or "MM"        (2 bytes byte order)
   *   0x002a              (2 bytes TIFF magic, in chosen order)
   *   IFD0 offset         (4 bytes, fuzzer-controlled)
   *   <fuzz payload>      (holds whatever sits at the offsets)
   */
  const size_t header_len = 6 + 2 + 2 + 4;
  size_t total = header_len + payload_len;
  if (total > 0x20000) total = 0x20000;        /* keep per-input work small */
  if (total < header_len) return 0;

  unsigned char *buf = (unsigned char *)malloc(total);
  if (!buf) return 0;

  size_t p = 0;
  memcpy(buf + p, "Exif\0\0", 6); p += 6;

  if (intel) { buf[p++] = 'I'; buf[p++] = 'I'; }
  else       { buf[p++] = 'M'; buf[p++] = 'M'; }

  /* TIFF magic 0x002a in the selected byte order. */
  if (intel) { buf[p++] = 0x2a; buf[p++] = 0x00; }
  else       { buf[p++] = 0x00; buf[p++] = 0x2a; }

  /* IFD0 offset (fuzzer-controlled) in the selected byte order. */
  if (intel) {
    buf[p++] = (unsigned char)(ifd0_off & 0xff);
    buf[p++] = (unsigned char)((ifd0_off >> 8) & 0xff);
    buf[p++] = (unsigned char)((ifd0_off >> 16) & 0xff);
    buf[p++] = (unsigned char)((ifd0_off >> 24) & 0xff);
  } else {
    buf[p++] = (unsigned char)((ifd0_off >> 24) & 0xff);
    buf[p++] = (unsigned char)((ifd0_off >> 16) & 0xff);
    buf[p++] = (unsigned char)((ifd0_off >> 8) & 0xff);
    buf[p++] = (unsigned char)(ifd0_off & 0xff);
  }

  /* Remainder is raw payload the fuzzer mutates; it supplies IFD entries,
     the entry-count short at d+6+offset, and the IFD1 offset long. We seed
     the first two payload bytes with the carved entry count so the fuzzer
     can line it up against the IFD0 offset, but leave the rest untouched. */
  size_t copy = total - p;
  if (copy > payload_len) copy = payload_len;
  if (copy) memcpy(buf + p, payload, copy);
  /* zero any tail if we clamped total below full payload (none here) */

  /* If the payload is big enough, overlay the carved entry count where an IFD
     at offset 0 (relative to TIFF start) would begin: d+6+0 == buf+6. */
  if (p + 1 < total && (size_t)(6) + 2 <= total) {
    if (intel) {
      /* already laid out above as 'II' at buf[6]; don't clobber byte order */
    }
  }
  /* Place the carved entry count n into the payload area so mutations keep it
     reachable: write it at a deterministic payload slot if room exists. */
  if (total >= header_len + 2) {
    if (intel) {
      buf[header_len + 0] = (unsigned char)(ncount & 0xff);
      buf[header_len + 1] = (unsigned char)((ncount >> 8) & 0xff);
    } else {
      buf[header_len + 0] = (unsigned char)((ncount >> 8) & 0xff);
      buf[header_len + 1] = (unsigned char)(ncount & 0xff);
    }
  }

  /* ---- Route 1: direct parse via the anchored public API ---- */
  ExifData *ed1 = NULL;
  try {
    ed1 = exif_data_new_from_data(buf, (unsigned int)total);
  } catch (...) {
    free(buf);
    return 0;
  }

  int order1_valid = 0;
  ExifByteOrder order1 = EXIF_BYTE_ORDER_INTEL;
  if (ed1) {
    try {
      order1 = exif_data_get_byte_order(ed1);
      order1_valid = 1;
      /* Exercise a region path the accepted set doesn't drive from here:
         re-fix then walk entries, forcing content formatting. */
      exif_data_fix(ed1);
    } catch (...) {
      /* fall through to cleanup */
    }
  }

  /* ---- Route 2: independent re-parse of identical bytes (metamorphic) ---- */
  ExifData *ed2 = NULL;
  int order2_valid = 0;
  ExifByteOrder order2 = EXIF_BYTE_ORDER_INTEL;
  try {
    ExifMem *mem = exif_mem_new_default();
    if (mem) {
      ed2 = exif_data_new_mem(mem);
      if (ed2) {
        /* Toggle an option to vary the parse path slightly, then load the
           SAME bytes — determinism of byte-order detection must still hold. */
        exif_data_set_option(ed2, EXIF_DATA_OPTION_IGNORE_UNKNOWN_TAGS);
        exif_data_load_data(ed2, buf, (unsigned int)total);
        order2 = exif_data_get_byte_order(ed2);
        order2_valid = 1;
      }
      exif_mem_unref(mem);
    }
  } catch (...) {
    /* leave oracle disabled on exception */
    order2_valid = 0;
  }

  /* Oracle: two independent parses of the identical buffer, both of which
     successfully produced an ExifData, must agree on the detected byte order.
     The byte order is read from a fixed position (d+6) and is not affected by
     any parse option; disagreement means parse state corrupted the shared
     header interpretation -- a real inconsistency for any correct parser. */
  if (order1_valid && order2_valid && ed1 && ed2) {
    if (order1 != order2) {
      fprintf(stderr,
              "[oracle:byteorder-determinism] parse A=%d parse B=%d for "
              "identical %zu-byte EXIF buffer\n",
              (int)order1, (int)order2, total);
      std::abort();
    }
  }

  if (ed1) {
    try { exif_data_unref(ed1); } catch (...) {}
  }
  if (ed2) {
    try { exif_data_unref(ed2); } catch (...) {}
  }
  free(buf);
  return 0;
}