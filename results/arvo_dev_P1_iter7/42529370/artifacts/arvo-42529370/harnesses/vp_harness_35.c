#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/* H10: reach decode_R2007 -> read_r2007_meta_data -> read_system_page
   via a synthesized AC1021 container. We first anchor the recorded PoC
   through dwg_decode exactly as the reference harness does, then build an
   AC1021 variant whose system-page size fields are carved from the fuzz
   bytes and drive it through dwg_decode again (new route: decode_R2007). */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: feed the PoC bytes to dwg_decode the same way the
     reference harness does (no re-encoding, no length prefix). This
     keeps the recorded AC1006 PoC a valid crash seed. ---- */
  if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
      Dwg_Data dwg;
      Bit_Chain dat = { NULL, 0, 0, 0, 0 };
      memset (&dwg, 0, sizeof (dwg));
      dat.chain = (unsigned char *)data;
      dat.size = size;
      dat.byte = 0;
      dat.bit = 0;
      if (dwg_decode (&dat, &dwg) < DWG_ERR_CRITICAL)
        {
          /* exercise a few resolver paths the earlier set already has,
             harmless if it survived */
          (void)dwg_model_space_object (&dwg);
        }
      dwg_free (&dwg);
    }

  /* ---- Exploration: build an AC1021 (R2007) container so dwg_decode
     dispatches into decode_R2007 -> read_r2007_meta_data ->
     read_system_page -> decompress_r2007. The controlling fields
     (pages_map_offset, size_comp, size_uncomp) are carved from the
     fuzz bytes and given the full range. ---- */
  if (size < 16)
    return 0;

  /* R2007 needs a reasonably sized buffer; the decoder reads a 0x80-byte
     file header plus the encrypted meta header. Allocate a generous but
     bounded container and splice fuzz-controlled fields into it. */
  const size_t container_sz = 2048;
  unsigned char *buf = (unsigned char *)malloc (container_sz);
  if (!buf)
    return 0;
  memset (buf, 0, container_sz);

  /* magic: "AC1021" selects R2007 decode path */
  memcpy (buf, "AC1021", 6);
  /* bytes 6..0x11 of the real header: codepage, etc. leave as fuzz-ish */
  {
    size_t hdrcopy = size < 0x80 ? size : 0x80;
    /* splice a copy of the fuzz bytes after the 6-byte magic so the
       early header vars (dwg_codepage, etc.) are driven by input, but
       keep the magic intact */
    for (size_t i = 6; i < hdrcopy && i < container_sz; i++)
      buf[i] = data[i % size];
    memcpy (buf, "AC1021", 6);
  }

  /* The R2007 file header lives at 0x80. read_r2007_meta_data reads
     from there and feeds size_comp / size_uncomp / repeat_count into
     read_system_page. Carve those controlling fields explicitly from
     the fuzz bytes so read_system_page sees attacker-chosen lengths. */
  {
    /* pages_map_offset region and page size fields: scatter 8 carved
       64-bit values across the 0x80 header area. These are the fields
       read_system_page trusts for its copy length. */
    size_t off = 0x80;
    size_t avail = size;
    for (int f = 0; f < 10 && off + 8 <= container_sz; f++)
      {
        uint64_t v = 0;
        for (int b = 0; b < 8; b++)
          v = (v << 8) | data[(f * 8 + b) % avail];
        /* write little-endian */
        for (int b = 0; b < 8; b++)
          buf[off + b] = (unsigned char)((v >> (8 * b)) & 0xff);
        off += 8;
      }
    /* fill the rest of the container tail with fuzz payload so that
       page_size vs dat->size-dat->byte checks can be satisfied and the
       memcpy/decompress path is reachable */
    for (size_t i = off; i < container_sz; i++)
      buf[i] = data[i % avail];
    memcpy (buf, "AC1021", 6);
  }

  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = buf;
    dat2.size = container_sz;
    dat2.byte = 0;
    dat2.bit = 0;
    /* new route: this dispatches to decode_R2007 (not touched by the
       earlier set), driving read_r2007_meta_data / read_system_page */
    (void)dwg_decode (&dat2, &dwg2);
    dwg_free (&dwg2);
  }

  free (buf);
  return 0;
}