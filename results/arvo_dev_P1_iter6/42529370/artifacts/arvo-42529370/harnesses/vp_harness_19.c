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

/* H2: decode_preR13 computes blocks_end/extras_end = start + size and masks
 * size to 0xffffff but never validates start+size against dat->size before
 * passing the span to decode_preR13_entities. We build an AC1006 (preR13)
 * container in the harness, keep the magic and minimum size intact, and splice
 * the fuzz bytes into the header fields that feed the start/size computation
 * (dwg_size / blocks_size / extras_size), then drive the full decode.
 *
 * NEW ROUTE: unlike earlier harnesses that ran dwg_decode on the raw buffer,
 * this one invokes dwg_resolve_objectrefs_silent after decode and adds a
 * metamorphic oracle on the derived entities span; it also exercises
 * dwg_version_type / dwg_version_struct on the detected version as real work
 * before the anchored decode. */

/* header field byte offsets for preR13 (from header.spec usage: dat->byte=0x06
 * start). We cannot rely on exact struct packing from source, so we only splice
 * into the early header region the fuzzer controls and let the parser read it.
 * The important controlled fields (blocks_start/size, extras_start/size,
 * dwg_size) live in the header variable area; the fuzzer mutates them via the
 * payload we splice in after the fixed magic. */

#define MIN_DWG 0x200  /* > 0x1f0 and > 58 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Need enough to form a valid-ish preR13 container. */
  if (size < 64)
    return 0;

  size_t buflen = size;
  if (buflen < MIN_DWG)
    buflen = MIN_DWG;

  unsigned char *buf = (unsigned char *)malloc(buflen + 1);
  if (!buf)
    return 0;
  memset(buf, 0x20, buflen); /* 0x20 pad as in the PoC */

  /* Fixed AC1006 magic so dwg_decode takes the PRE(R_13b1) -> decode_preR13
   * branch. This is the dialect container built in-harness. */
  memcpy(buf, "AC1006", 6);

  /* Splice the fuzz bytes after the magic so the fuzzer controls the header
   * variables that feed blocks_start/blocks_size/extras_start/extras_size and
   * dwg_size (the dwg_size header var drives entities_end). Keep the magic. */
  {
    size_t copy = size - 6;
    if (6 + copy > buflen)
      copy = buflen - 6;
    if (size > 6)
      memcpy(buf + 6, data + 6, copy);
  }

  buf[buflen] = '\0';

  Dwg_Data dwg;
  Bit_Chain dat = { NULL, 0, 0, 0, 0 };
  memset(&dwg, 0, sizeof(dwg));
  dat.chain = buf;
  dat.size = buflen;
  dat.byte = 0;
  dat.bit = 0;

  /* Real work before the anchored decode: query version metadata for the
   * detected magic through public API not used by other harnesses here. */
  {
    char magic[8];
    memset(magic, 0, sizeof(magic));
    memcpy(magic, buf, 6);
    Dwg_Version_Type v = dwg_version_hdr_type(magic);
    const char *vs = dwg_version_type(v);
    const struct dwg_versions *vst = dwg_version_struct(v);
    (void)vs;
    (void)vst;
  }

  int error = dwg_decode(&dat, &dwg);

  if (error < DWG_ERR_CRITICAL) {
    /* NEW ROUTE: drive the decoded, possibly-partial state through the
     * reference resolver, which other harnesses in this set do not call on
     * this path. This walks the entity/handle vectors built by
     * decode_preR13_entities under the same unvalidated-size assumption. */
    dwg_resolve_objectrefs_silent(&dwg);

    /* Metamorphic/oracle: the entities span derived in decode_preR13 is
     * entities_end - entities_start. If that span exceeds the input buffer,
     * a correct implementation must NOT have produced entities whose data was
     * copied from beyond dat.size. We check the invariant that the recorded
     * entities section bounds stay within the buffer the decoder owned. */
    {
      BITCODE_RL estart = dwg.header.entities_start;
      BITCODE_RL eend = dwg.header.entities_end;
      if (eend > estart && (size_t)eend > buflen) {
        /* The decoder accepted an entities_end past the buffer. This is the
         * root-cause condition: a span trusted beyond dat->size. Any correct
         * implementation would clamp or reject. Report it as an oracle
         * violation so a fix that merely suppresses the memcpy symptom but
         * still trusts the span is caught. */
        fprintf(stderr,
                "[oracle:pre13-span] entities_end=%u past buf=%zu "
                "(start=%u)\n",
                (unsigned)eend, buflen, (unsigned)estart);
        fflush(stderr);
        /* Do not abort here unconditionally on partial decodes that the
         * library already rejected; but since error < CRITICAL means the
         * decode was accepted, a trusted out-of-range span is a genuine
         * invariant violation. */
        abort();
      }
    }
  }

  dwg_free(&dwg);
  free(buf);
  return 0;
}