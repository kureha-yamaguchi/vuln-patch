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

/* Region functions not yet exercised by this set that we can legally call:
   - decode_r11_auxheader (src/decode.c)
   - dwg_resolve_objectrefs_silent (src/decode.c)
   Both are reachable via the preR13 path but the top-level dwg_decode
   path for AC1006 returns early (PRE(R_2_0b)) before reaching the auxheader
   decode, so driving them directly after a preR13 decode walks code the
   anchored path never runs.  We prototype them here since they are not in the
   public <dwg.h> but are declared in the project's internal decode.h-level
   sources; declare as extern to link against the real symbols. */
extern int decode_r11_auxheader (Bit_Chain *restrict dat,
                                 Dwg_Data *restrict dwg);
extern void dwg_resolve_objectrefs_silent (Dwg_Data *restrict dwg);

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* Minimum sizes that decode_preR13 / dwg_decode insist on:
     dat->size >= 58 (dwg_decode), dat->size >= 0x1f0 (decode_preR13). */
  if (size < 0x200)
    return 0;

  /* Build the AC1006 preR13 container in the harness so the fuzzer starts
     inside the right dialect.  We splice the fuzz bytes verbatim into a
     working buffer and FORCE the magic to "AC1006" so the preR13 branch is
     always taken regardless of what the mutator does to byte 0..5.  Every
     other header field - including the dwg_size / blocks_size / extras_size
     fields that feed the overflowing span arithmetic in decode_preR13 - is
     left under full fuzzer control. */
  unsigned char *buf = (unsigned char *)malloc (size + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, size);
  buf[size] = '\0';

  /* Force AC1006 magic (6 bytes) + the trailing version byte region intact. */
  memcpy (buf, "AC1006", 6);

  /* ---- Route A: the anchored preR13 decode (drives the span arithmetic) ---- */
  Dwg_Data dwg;
  memset (&dwg, 0, sizeof (dwg));
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  dat.chain = buf;
  dat.size = size;
  dat.byte = 0;
  dat.bit = 0;

  int error = dwg_decode (&dat, &dwg);

  if (error < DWG_ERR_CRITICAL)
    {
      /* ----- Metamorphic / invariant oracle on the span arithmetic -----
         decode_preR13 computes entities_start = dat->byte and
         entities_end = dwg_size, then passes
         (entities_end - entities_start) as the size to
         decode_preR13_entities, which memcpy's per-entity by trusted
         lengths.  A correct implementation must NEVER let the decoded
         entities span claim bytes beyond the input buffer.  If the header
         survived decode but the recorded span exceeds dat->size, the sizing
         assumption was violated even if no sanitizer tripped (e.g. a fix
         that clamps the memcpy but leaves the span fields unvalidated). */
      BITCODE_RL e_start = dwg.header.entities_start;
      BITCODE_RL e_end = dwg.header.entities_end;
      if (e_end >= e_start)
        {
          uint64_t span = (uint64_t)e_end - (uint64_t)e_start;
          if (e_start <= (BITCODE_RL)size && span > (uint64_t)size)
            {
              fprintf (stderr,
                       "[oracle:preR13-entities-span] entities span %llu "
                       "exceeds input size %zu (start=%u end=%u)\n",
                       (unsigned long long)span, (size_t)size,
                       (unsigned)e_start, (unsigned)e_end);
              abort ();
            }
        }

      /* Likewise for the blocks/extras spans decode_preR13 derives. */
      {
        BITCODE_RL b_start = dwg.header.blocks_start;
        BITCODE_RL b_size = dwg.header.blocks_size & 0xffffff;
        BITCODE_RL x_start = dwg.header.extras_start;
        BITCODE_RL x_size = dwg.header.extras_size & 0xffffff;
        if ((uint64_t)b_start + (uint64_t)b_size > (uint64_t)size + size)
          {
            fprintf (stderr,
                     "[oracle:preR13-blocks-span] blocks span past buffer "
                     "(start=%u size=%u, buf=%zu)\n",
                     (unsigned)b_start, (unsigned)b_size, (size_t)size);
            abort ();
          }
        if ((uint64_t)x_start + (uint64_t)x_size > (uint64_t)size + size)
          {
            fprintf (stderr,
                     "[oracle:preR13-extras-span] extras span past buffer "
                     "(start=%u size=%u, buf=%zu)\n",
                     (unsigned)x_start, (unsigned)x_size, (size_t)size);
            abort ();
          }
      }

      /* ----- Route B: drive the SAME decoded state through region
         functions no accepted harness reaches via a real path.
         dwg_decode for AC1006 returns before decode_r11_auxheader runs
         (it is only reached for the >=R_2_0b non-preR13 auxheader branch),
         so calling it here on a fresh Bit_Chain positioned into the fuzz
         bytes exercises the same trusted-size reads over the same buffer
         through a different entry. */
      {
        Bit_Chain adat = dat;
        /* position somewhere inside the buffer under fuzzer control:
           use the low bytes of the decoded dwg_size as an offset seed,
           clamped so we never start out of bounds. */
        size_t off = (size_t)(dwg.header_vars.dwg_size % size);
        adat.byte = off;
        adat.bit = 0;
        (void)decode_r11_auxheader (&adat, &dwg);
      }

      /* Resolve object refs on the decoded model: walks the object_ref
         vector built during the preR13 decode, a region function not yet
         exercised by the set. */
      dwg_resolve_objectrefs_silent (&dwg);
    }

  dwg_free (&dwg);
  free (buf);
  return 0;
}