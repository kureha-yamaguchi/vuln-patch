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

/* Route into the R2004/R2007 compressed-section path (read_data_section, H8).
 * The reference harness feeds (data,size) straight to dwg_decode as the Bit_Chain
 * chain when the first bytes are "AC". We keep that mapping exactly for the
 * anchoring PoC, and additionally synthesise an AC1018 (R2004) container around
 * fuzzer bytes so mutated inputs reach decode_R2004 -> read_data_section, a
 * route no accepted harness has driven.
 */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 1)
    return 0;

  /* Decide the route from the very first fuzz byte, but never consume bytes
     away from the API in the anchor case: if the input already begins with
     "AC10xx" we pass it through byte-for-byte exactly like the reference
     harness (so the recorded PoC still reaches decode_preR13's memcpy). */
  int already_ac = (size > 4 && data[0] == 'A' && data[1] == 'C'
                    && data[2] == '1' && data[3] == '0');

  unsigned char *buf = NULL;
  size_t buflen = 0;
  int owns = 0;

  if (already_ac)
    {
      /* ANCHOR: identical byte-to-API mapping as the reference harness. */
      buf = (unsigned char *)data;
      buflen = size;
      owns = 0;
    }
  else
    {
      /* EXPLORE: build an R2004 (AC1018) container so dwg_decode dispatches to
         decode_R2004 -> read_file_header / read_data_section, driving the
         r2007/r2004 compressed-section length assumptions (H8). The fuzzer owns
         everything after the fixed magic, including the section/page size
         fields deep inside the container. */
      size_t need = size + 128;
      buf = (unsigned char *)malloc (need);
      if (!buf)
        return 0;
      memset (buf, 0, need);
      /* AC1018 == R_2004 version header */
      memcpy (buf, "AC1018", 6);
      /* Fill the standard R2004 fixed header slack region with fuzzer bytes,
         starting after the 6-byte magic. The fuzzer controls the R2004 header
         (crc-seed/offsets/sizes), the system section map and the section/page
         data_size fields that read_data_section trusts. */
      memcpy (buf + 6, data, size);
      buflen = size + 6;
      owns = 1;
    }

  if (buflen < 58)
    {
      if (owns)
        free (buf);
      return 0;
    }

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset (&dwg, 0, sizeof (dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  int err = dwg_decode (&dat, &dwg);

  /* ORACLE: the root cause this set probes is that the decoder trusts
     file-supplied section offsets/sizes without bounding them against the
     actual input buffer. After a successful-enough decode, every populated
     section descriptor must describe a region that fits inside the buffer we
     handed in. A correct implementation (or a complete fix) must never leave a
     trusted section start+size extending past dat.size. If it does, the same
     unvalidated-length assumption survived the fix even if no memcpy tripped
     ASan on this particular input. */
  if (err < DWG_ERR_CRITICAL && dwg.header.num_sections
      && dwg.header.section != NULL)
    {
      BITCODE_RL ns = dwg.header.num_sections;
      /* guard against an absurd count so we don't fault in the oracle loop */
      if (ns <= dwg.header.num_sections && ns < 0x100000)
        {
          for (BITCODE_RL i = 0; i < ns; i++)
            {
              uint64_t s = (uint64_t)dwg.header.section[i].address;
              uint64_t sz = (uint64_t)dwg.header.section[i].size;
              /* Only flag clearly-populated descriptors to avoid false
                 positives on zeroed/unused slots. */
              if (sz == 0)
                continue;
              if (s > (uint64_t)buflen || sz > (uint64_t)buflen
                  || s + sz > (uint64_t)buflen)
                {
                  /* The decoder accepted a section whose trusted bounds run
                     past the real buffer: the exact invariant whose violation
                     drives the preR13 / r2007 overreads. */
                  fprintf (stderr,
                           "[oracle:section-oob] section[%u] start=%llu "
                           "size=%llu exceeds buffer=%zu\n",
                           (unsigned)i, (unsigned long long)s,
                           (unsigned long long)sz, (size_t)buflen);
                  abort ();
                }
            }
        }
    }

  /* Also cross-check the preR13 trusted entities bounds, which is the literal
     root-cause field set (entities_start/entities_end). These are only
     meaningful for the preR13 path but harmless to inspect otherwise. */
  if (err < DWG_ERR_CRITICAL)
    {
      uint64_t es = (uint64_t)dwg.header.entities_start;
      uint64_t ee = (uint64_t)dwg.header.entities_end;
      if (ee > es && ee - es != 0 && ee > (uint64_t)buflen
          && es <= (uint64_t)buflen)
        {
          fprintf (stderr,
                   "[oracle:entities-oob] entities_end=%llu exceeds "
                   "buffer=%zu (start=%llu)\n",
                   (unsigned long long)ee, (size_t)buflen,
                   (unsigned long long)es);
          abort ();
        }
    }

  dwg_free (&dwg);
  if (owns)
    free (buf);
  return 0;
}