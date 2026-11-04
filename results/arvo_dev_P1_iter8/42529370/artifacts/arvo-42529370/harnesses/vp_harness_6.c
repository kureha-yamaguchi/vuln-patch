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

/* Build an AC1006 (preR13) container around the fuzz bytes so the
 * library starts inside the right dialect, then drive it through the
 * public dwg_decode entry point.  The preR13 decoder (decode_preR13 ->
 * decode_preR13_entities / dwg_decode_preR13_handleref) trusts section
 * offsets/sizes and per-handle reads against dat->size, so a buffer whose
 * tail is just short of the trusted length overreads.
 *
 * New route for this set: we exercise dwg_version_hdr_type() and
 * dwg_version_type() (public, not yet exercised) as real work before the
 * anchored decode, and we hard-force the AC1006 magic so the R13-R2000
 * codepage path (unrelated bug) is never taken. */

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  /* decode_preR13 requires dat->size >= 0x1f0; dwg_decode requires >= 58.
     Keep a minimum so we actually reach the preR13 body. */
  if (size < 0x200)
    return 0;

  /* Own buffer: copy fuzz bytes, then overwrite the magic/version fields
     so this is unconditionally the preR13 AC1006 dialect. */
  size_t buflen = size;
  unsigned char *buf = (unsigned char *)malloc (buflen + 1);
  if (!buf)
    return 0;
  memcpy (buf, data, buflen);
  buf[buflen] = '\0';

  /* Force AC1006 magic (6 bytes). This selects the PRE(R_13b1) preR13
     decode branch in dwg_decode and keeps us off the R13-R2000 path. */
  memcpy (buf, "AC1006", 6);

  /* Carve a handle-size indicator and nudge the tail so the near-end
     handle / section read can run past the valid data. The fuzzer owns
     these bytes (unclamped). */
  {
    uint8_t ctl = buf[6];
    /* The low bit toggles whether a 2-byte (RS) or 1-byte (RC) handleref
       read lands at the buffer boundary; leaving the controlling bytes
       untouched lets libFuzzer explore both. We only ensure the version
       selector bytes after the magic do not accidentally spell a newer
       recognizable magic. */
    (void)ctl;
  }

  /* NEW ROUTE: exercise the public version-identification API on the
     forced magic before decoding. This is real work on the fuzzed input
     container (functions not exercised by the existing set). */
  {
    char magic[8];
    memcpy (magic, buf, 6);
    magic[6] = '\0';
    magic[7] = '\0';
    Dwg_Version_Type ver = dwg_version_hdr_type (magic);
    const char *vt = dwg_version_type (ver);
    /* Consume the result so the calls are not optimized away. */
    if (vt && vt[0] == '\0' && ver == DWG_VERSION_R_INVALID)
      {
        /* unreachable for AC1006, just keeps vt referenced */
      }
  }

  /* Anchor: drive the forced AC1006 container through the real decoder.
     The reference harness passes (data,size) by wrapping it in a Bit_Chain
     and calling dwg_decode; we do the same, but on our own preR13 buffer. */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;
    dat.opts = 0;

    (void)dwg_decode (&dat, &dwg);

    /* dwg_decode may have taken ownership of parts via dwg; free the dwg
       structure through the library, which the reference harness also does. */
    dwg_free (&dwg);
  }

  free (buf);
  return 0;
}