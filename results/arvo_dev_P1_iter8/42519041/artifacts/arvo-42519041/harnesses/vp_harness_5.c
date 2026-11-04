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

/*
 * H4: read_2004_section_header route.
 *
 * Root cause: the bit-level readers (bit_read_B et al.) assume the cursor is
 * still strictly inside the chain before dereferencing chain[byte]. A short /
 * undersized AcDb:Header section makes dwg_decode_header_variables walk the
 * whole spec field list past end-of-buffer, over-reading by one.
 *
 * The PoC crashes on the R13-R2000 (AC1015) plain layout. This harness takes a
 * DIFFERENT route to the SAME faulting helper: it forces the R2004 (AC1018)
 * dialect so dwg_decode dispatches to decode_R2004 -> read_2004_section_header
 * -> dwg_decode_header_variables. On that path the section chains are built
 * from a decompressed section whose size may be smaller than the field list
 * requires, reproducing the identical over-read on code the R13-R2000 fix did
 * not touch.
 *
 * ANCHOR: we keep the reference harness's byte-to-API mapping. When the fuzz
 * input already starts with a DWG magic ("AC"), we feed (data,size) straight
 * into dwg_decode exactly as the reference harness does. That preserves the
 * recorded PoC as a valid seed (its first bytes are "AC1015..."), so the known
 * R13-R2000 crash is still reachable. EXPLORE: when the carved control byte
 * selects it, we instead splice an R2004 container header (AC1018) over the
 * leading magic and drive the same payload through the R2004 branch.
 *
 * We deliberately avoid the preR13 / dwg_add_Document teardown path (the
 * unrelated double-free): we only ever reach dwg_decode with an AC1xxx magic,
 * never a preR13 version, and we never round-trip through encode.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* dwg_decode rejects anything < 58 bytes; keep enough to be meaningful. */
  if (size < 64)
    return 0;

  /* Mirror the reference harness's detection gate: only drive DWG decode. */
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0;

  /* Carve a single control byte that decides whether we take the anchor route
     (feed PoC bytes verbatim, reaching the known R13-R2000 site) or the
     explore route (rewrite magic to AC1018 => R2004 path to the same helper).
     Use the last byte so libFuzzer mutation of the PoC flips it freely without
     disturbing the leading magic the decoder keys on. */
  unsigned char ctrl = data[size - 1];

  /* Make a private, NUL-terminated copy; the library may read one past end. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  if (ctrl & 1)
    {
      /* EXPLORE route: force the R2004 (AC1018) dialect.
       * dwg_version_hdr_type maps the 6-char magic; "AC1018" => R_2004, which
       * makes dwg_decode dispatch to decode_R2004 -> read_2004_section_header.
       * We overwrite only the 6-byte magic and leave the rest of the fuzz
       * payload (the R2004 file header / section map / compressed section
       * bytes and their declared sizes) under the fuzzer's control, so the
       * decompressed AcDb:Header can end up shorter than the variable list. */
      memcpy (buf, "AC1018", 6);
    }
  /* else: ANCHOR route. Leave the magic exactly as the input provides it, so
     the recorded PoC ("AC1015...") reaches decode_R13_R2000 unchanged. */

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));

  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  /* Same call the reference harness makes with the same (chain,size). This is
     the one entry point into the whole region; everything below (decode_R2004,
     read_2004_section_header, dwg_decode_header_variables, bit_read_B) is
     reached internally. */
  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      free (buf);
      return 0;
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}