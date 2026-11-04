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

/* Drive the recorded PoC exactly as the reference harness does (anchor),
   then open the R2004 (AC1018) section-paged route into
   read_2004_section_header -> dwg_decode_header_variables -> bit_read_B (H1). */

static void run_decode (const unsigned char *buf, size_t len)
{
  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };

  if (len < 3 || buf[0] != 'A' || buf[1] != 'C')
    return;

  memset (&dwg, 0, sizeof (dwg));
  dat.chain = (unsigned char *)buf;
  dat.size = len;

  /* classify version magic via the uncovered public helper */
  {
    char magic[8];
    Dwg_Version_Type v;
    size_t n = len < 6 ? len : 6;
    memset (magic, 0, sizeof (magic));
    memcpy (magic, buf, n);
    v = dwg_version_hdr_type (magic);
    (void)dwg_version_type (v); /* uncovered route-in function */
  }

  if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
    {
      dwg_free (&dwg);
      return;
    }
  dwg_free (&dwg);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* ----------------------------------------------------------------
   * 1) ANCHOR: feed the raw PoC bytes to dwg_decode exactly as the
   *    reference harness does. The seeded PoC (AC1015...) dispatches
   *    into decode_R13_R2000 and reproduces the original site; this
   *    keeps the byte-to-API mapping intact so the PoC remains valid.
   * ---------------------------------------------------------------- */
  run_decode (data, size);

  /* ----------------------------------------------------------------
   * 2) EXPLORE (H1): build an R2004 (AC1018) container around the
   *    fuzz bytes so dwg_decode dispatches to decode_R2004 ->
   *    read_2004_section_header -> dwg_decode_header_variables, a path
   *    no accepted harness has walked. The 0x80-byte R2004 file header
   *    is XOR-scrambled; we let the fuzzer own the scrambled payload,
   *    the section page map and the compressed AcDb:Header fields.
   *
   *    We do NOT clamp the controlling length / size fields: those are
   *    carved straight from the fuzz bytes so the end-of-buffer guard
   *    in bit_read_B can be violated on the decompressed heap buffer.
   * ---------------------------------------------------------------- */
  {
    size_t cap = size + 0x80;
    unsigned char *buf = (unsigned char *)malloc (cap + 1);
    if (!buf)
      return 0;

    memset (buf, 0, cap + 1);

    /* AC1018 magic -> SINCE(R_2004) -> decode_R2004 */
    memcpy (buf, "AC1018", 6);
    buf[6] = 0;
    buf[7] = 1;

    /* bytes 0x07..0x0d: codepage / preview / maint fields, keep
       small defaults; then splice the fuzz bytes into everything
       from offset 0x0d onward so the fuzzer controls the encrypted
       R2004 header, the section page map, section info entries and
       the compressed AcDb:Header payload (decompressed-size fields
       included). */
    {
      size_t off = 0x0d;
      size_t avail = cap - off;
      size_t take = size < avail ? size : avail;
      memcpy (buf + off, data, take);
    }

    run_decode (buf, cap);

    free (buf);
  }

  /* ----------------------------------------------------------------
   * 3) EXPLORE (H1 sibling dialect): same container, but AC1024
   *    (R2010+) which also funnels through decode_R2004 and the same
   *    read_2004_section_header on a decompressor-sized heap buffer.
   * ---------------------------------------------------------------- */
  {
    size_t cap = size + 0x80;
    unsigned char *buf = (unsigned char *)malloc (cap + 1);
    if (!buf)
      return 0;

    memset (buf, 0, cap + 1);
    memcpy (buf, "AC1024", 6);
    buf[6] = 0;
    buf[7] = 1;

    {
      size_t off = 0x0d;
      size_t avail = cap - off;
      size_t take = size < avail ? size : avail;
      memcpy (buf + off, data, take);
    }

    run_decode (buf, cap);

    free (buf);
  }

  return 0;
}