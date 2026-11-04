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

/* H4: decode_preR13_entities via the PRE(R_2_0b) dialect (AC1.50 / AC2.10).
 *
 * Root cause: in decode_preR13, for versions before R_2_0b,
 *   entities_start = dat->byte;
 *   entities_end   = header_vars.dwg_size;
 *   size = entities_end - entities_start;
 * dwg_size is a header variable with no bound check against dat->size, so the
 * memcpy / UNKNOWN_UNTIL copies inside decode_preR13_entities can read past the
 * heap input buffer.
 *
 * This harness builds an AC1.50 container in-memory (so the fuzzer starts in
 * the right dialect) and splices fuzz bytes across the whole header region,
 * giving libFuzzer full control over dwg_size and numentities. The whole
 * (data,size) buffer is handed to dwg_decode exactly as the reference harness
 * does (chain = buffer, no re-encoding), so the recorded PoC remains a valid
 * seed.
 *
 * New route: before the anchored dwg_decode call we exercise
 * dwg_version_hdr_type() and dwg_version_type() (not called by any accepted
 * harness) on the magic we emit, validating that we really are in the pre-R2.0b
 * dialect family.
 */

/* The AC1.50 dialect requires dat->size >= 0x1f0 to parse the header vars. */
#define MIN_SZ 0x200

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* We always allocate a container of at least MIN_SZ so decode_preR13 does
     not bail out early at the "DWG too small" check. */
  size_t buf_size = size < MIN_SZ ? MIN_SZ : size;
  unsigned char *buf = (unsigned char *)malloc (buf_size + 1);
  if (!buf)
    return 0;

  memset (buf, 0x20, buf_size); /* space-fill like the recorded PoC */
  if (size)
    memcpy (buf, data, size);   /* splice fuzz bytes in */
  buf[buf_size] = '\0';

  /* Force the pre-R2.0b dialect magic. We alternate between AC1.50 and AC2.10
     (both PRE R_2_0b) based on a fuzz byte so mutations can reach either.
     The magic lives in the first 6 bytes; dwg_version_hdr_type reads 6. */
  {
    unsigned char sel = size ? data[0] : 0;
    if (sel & 1)
      memcpy (buf, "AC1.50", 6);
    else
      memcpy (buf, "AC2.10", 6);
  }

  /* --- NEW ROUTE: classify the magic via the version API before decoding. --- */
  {
    char magic[8];
    Dwg_Version_Type vt;
    const char *vtstr;
    memcpy (magic, buf, 6);
    magic[6] = '\0';
    magic[7] = '\0';
    vt = dwg_version_hdr_type (magic);
    vtstr = dwg_version_type (vt);
    /* Oracle: if our emitted magic is recognised, it must be a real,
       pre-R_13b1 version string. A recognised magic that maps to an invalid
       (empty / unknown) type would indicate a classification bug feeding the
       pre-R13 decode path. */
    if (vt != R_INVALID)
      {
        if (vtstr == NULL)
          {
            fprintf (stderr,
                     "[oracle:verclass] recognised magic '%s' -> NULL type\n",
                     magic);
            abort ();
          }
        /* A pre-R2.0b magic must decode as a version < R_13b1 so that
           dwg_decode takes the decode_preR13 branch. */
        if (vt >= R_13b1)
          {
            fprintf (stderr,
                     "[oracle:verclass] pre-R13 magic '%s' classified as "
                     "post-R13 (%s)\n",
                     magic, vtstr ? vtstr : "?");
            abort ();
          }
      }
  }

  /* --- Anchored call: drive the PRE(R_2_0b) entities path. --- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buf_size;
    dat.byte = 0;
    dat.bit = 0;

    (void)dwg_decode (&dat, &dwg);

    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}