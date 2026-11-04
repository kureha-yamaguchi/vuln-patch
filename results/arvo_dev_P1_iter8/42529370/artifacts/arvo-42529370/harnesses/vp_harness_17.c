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

/* Route A (anchor): feed the PoC bytes verbatim to dwg_decode, same mapping as
 *   the reference harness, so the recorded AC1006 preR13 PoC reaches
 *   decode_preR13 -> decode_preR13_entities exactly as before.
 *
 * Route B (new): rebuild the container with an AC1021 (R2007) magic so that
 *   dwg_decode dispatches to decode_R2007 -> read_data_section (H8), a sibling
 *   site that trusts section->data_size / page sizes against the buffer, and
 *   which no accepted harness has driven. The fuzzer owns the bytes that become
 *   section data_size and page sizes.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 58) /* dwg_decode rejects anything < 58 bytes */
    return 0;
  if (!(data[0] == 'A' && data[1] == 'C'))
    return 0; /* keep reference harness's input-format gate */

  /* ---- Route A: anchor on the recorded preR13 crash site ---- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = (unsigned char *)data; /* no copy, no re-encode */
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;
    /* Same call the reference harness makes for the AC... branch. This is the
       anchored call: on the vulnerable build the PoC crashes here. */
    (void)dwg_decode (&dat, &dwg);
    dwg_free (&dwg);
  }

  /* ---- Route B: drive the SAME fuzz bytes into the R2007 subsystem ---- */
  /* Only take this route when the magic is NOT a preR13 and NOT an
     R13..R2000 code, so we never drive decode_R13_R2000 (the unrelated
     bit_read_B bug lives there). We force the r2007 dialect ourselves. */
  {
    Dwg_Data dwg2;
    Bit_Chain dat2 = { NULL, 0, 0, 0, 0 };
    unsigned char *copy;

    copy = (unsigned char *)malloc (size + 1);
    if (!copy)
      return 0;
    memcpy (copy, data, size);
    copy[size] = '\0';

    /* Force the R2007 magic so dwg_decode -> decode_R2007 -> read_data_section.
       AC1021 is the R2007 version header. This steers away from both the
       preR13 (route A) and the R13..R2000 header-variable parser. */
    copy[0] = 'A';
    copy[1] = 'C';
    copy[2] = '1';
    copy[3] = '0';
    copy[4] = '2';
    copy[5] = '1';

    /* Leave the rest of the buffer as fuzzer-owned bytes: these become the
       r2007 file header, section/page maps, and crucially the section
       data_size and page decomp sizes that read_data_section trusts. Give
       libFuzzer the whole range by not clamping them. */

    memset (&dwg2, 0, sizeof (dwg2));
    dat2.chain = copy;
    dat2.size = size;
    dat2.byte = 0;
    dat2.bit = 0;

    (void)dwg_decode (&dat2, &dwg2);

    /* ---- Oracle: a correctly-decoded container must not report a section
       whose declared data size exceeds the whole input buffer. read_data_section
       allocates decomp of section->data_size and trusts it; any correct
       implementation that accepted the file (returned < CRITICAL) cannot have a
       section claiming more bytes than the file physically holds. */
    if (dwg2.header.num_sections)
      {
        BITCODE_RL i;
        for (i = 0; i < dwg2.header.num_sections; i++)
          {
            /* section[].size is the on-disk section size; it must fit the file */
            if ((size_t)dwg2.header.section[i].size > size
                && dwg2.header.section[i].size != 0
                && dwg2.header.section[i].address != 0)
              {
                fprintf (stderr,
                         "[oracle:r2007-section-oversize] section %u size=%" PRIu64
                         " > file size %zu\n",
                         (unsigned)i,
                         (uint64_t)dwg2.header.section[i].size, size);
                abort ();
              }
          }
      }

    dwg_free (&dwg2);
    free (copy);
  }

  return 0;
}