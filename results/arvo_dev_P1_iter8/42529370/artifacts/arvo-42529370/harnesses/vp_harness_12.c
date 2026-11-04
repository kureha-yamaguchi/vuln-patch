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
 * H8 route: drive the recorded PoC exactly as the reference harness does
 * (AC10xx magic -> dwg_decode -> decode_preR13 ...), BUT additionally open a
 * NEW route into the R2004/R2007 compressed-section region by re-driving the
 * same fuzz bytes through an AC1021 (R_2007) container so dwg_decode routes to
 * decode_R2007 -> read_data_section, a path no accepted harness has entered.
 *
 * We take the most direct route first: feed (data,size) to dwg_decode the same
 * way the reference harness does, so the seeded PoC still reaches its site.
 * Then, as genuine extra work that runs on the FIXED build, we splice an AC1021
 * magic over a copy of the same bytes and decode that, exercising the r2007
 * decompression path (read_data_section, decode_R2007) with fuzzer-controlled
 * section/page sizes carried in the trailing bytes.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* ---- Anchor: feed the PoC bytes to dwg_decode exactly as the reference
   * harness does (same byte-to-API mapping, no re-encoding). ---- */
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
          /* nothing further needed; just free */
        }
      dwg_free (&dwg);
    }

  /* ---- Explore (NEW ROUTE): build an R_2007 (AC1021) container from the same
   * bytes so dwg_decode -> decode_R2007 -> read_data_section runs. The fuzzer
   * owns the whole buffer after the magic, including the r2007 file-header,
   * section-map and page sizes consumed by that path. ---- */
  if (size < 128)
    return 0;

  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    unsigned char *buf = (unsigned char *)malloc (size + 1);
    if (!buf)
      return 0;
    memcpy (buf, data, size);
    buf[size] = '\0';

    /* Force the R_2007 dialect regardless of the PoC's own magic.
     * AC1021 is the version code dwg_version_hdr_type maps to R_2007, which
     * dwg_decode dispatches to decode_R2007 -> read_data_section. */
    buf[0] = 'A';
    buf[1] = 'C';
    buf[2] = '1';
    buf[3] = '0';
    buf[4] = '2';
    buf[5] = '1';
    /* keep buf[6] as whatever the fuzzer mutated (magic[6] handling in
     * dwg_decode only special-cases AC103-4). */

    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = buf;
    dat2.size = size;
    dat2.byte = 0;
    dat2.bit = 0;

    /* decode_R2007 reads its file header / section maps / page maps straight
     * from this buffer; section->data_size and per-page decomp sizes are
     * fuzzer-controlled and only capped at 790Mb in read_data_section, so the
     * same unvalidated-length-vs-buffer assumption is exercised here. */
    if (dwg_decode (&dat2, &dwg2) < DWG_ERR_CRITICAL)
      {
        /* ok */
      }
    dwg_free (&dwg2);
    free (buf);
  }

  return 0;
}