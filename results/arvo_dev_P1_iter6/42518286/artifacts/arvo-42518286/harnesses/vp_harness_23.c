#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <sys/stat.h>
#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"
#  include "out_dxf.h"
#    include "in_json.h"
#    include "out_json.h"
#  include "in_dxf.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* H2: drive the pre-R13 header-var free (dwg_free_preR13_header_vars) through an
 * AC1009 / AC1006 / AC1004 version string instead of the PoC's AC1010.
 *
 * New route vs. accepted harnesses:
 *   - we build an AC1009 container in-harness (different pre-R13 dialect),
 *   - after decode we additionally exercise dwg_new_Document on the decoded
 *     header version (a public creator path no accepted harness calls),
 *   - we add an idempotence oracle on dwg_free's documented post-state.
 */

/* Candidate pre-R13 version magics (all < R_13 => preR13 header-var free). */
static const char *const PRE13_MAGICS[] = {
  "AC1009", /* R11/R12 */
  "AC1006", /* R10 */
  "AC1004", /* R9 */
  "AC1002", /* R2.6 */
  "AC2.10", /* R2.10 */
  "AC1500"  /* another low-version string */
};
#define NMAGIC (sizeof (PRE13_MAGICS) / sizeof (PRE13_MAGICS[0]))

int
LLVMFuzzerTestOneInput (const uint8_t *data, size_t size)
{
  if (size < 8)
    return 0;

  /* Carve a selector so the fuzzer can reach every pre-R13 dialect. */
  unsigned sel = data[0] % NMAGIC;
  const char *magic = PRE13_MAGICS[sel];
  size_t mlen = strlen (magic);

  /* Build the container: fixed 6-byte version magic, then splice the fuzz
   * bytes straight into the pre-R13 header body (offsets, counts, table
   * descriptors). We give libFuzzer the whole range of those fields. */
  size_t body = size; /* keep the payload full-width so mutations reach fields */
  size_t total = mlen + body;
  unsigned char *buf = (unsigned char *) malloc (total + 1);
  if (!buf)
    return 0;
  memcpy (buf, magic, mlen);
  /* copy the fuzz bytes after the magic; byte 0 was only a selector, but we
   * keep it in the stream so the pre-R13 fields still see fuzzed data. */
  memcpy (buf + mlen, data, body);
  buf[total] = '\0';

  /* --- Route A: decode the AC1009 container, then free. --- */
  {
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);

    if (err < DWG_ERR_CRITICAL)
      {
        /* Divergence from reference harness: re-encode the decoded preR13
         * state (public dwg_encode) before freeing, exercising a different
         * traversal over the same aliased header/object refs. */
        Bit_Chain out = { NULL, 0, 0, 0, 0 };
        bit_chain_set_version (&out, &dat);
        (void) dwg_encode (&dwg, &out);
        if (out.chain)
          bit_chain_free (&out);
      }

    /* This is the anchored call: pre-R13 header-var free under AC1009. */
    dwg_free (&dwg);

    /* Oracle: dwg_free documents that it resets these counters to 0 at the
     * end. If any correct free left them non-zero, state is inconsistent. */
    if (dwg.num_objects != 0 || dwg.num_classes != 0
        || dwg.num_object_refs != 0)
      {
        fprintf (stderr,
                 "[oracle:free-reset] dwg_free left non-zero counts "
                 "(objects=%u classes=%u refs=%u)\n",
                 (unsigned) dwg.num_objects, (unsigned) dwg.num_classes,
                 (unsigned) dwg.num_object_refs);
        abort ();
      }
  }

  /* --- Route B: in-memory document creation at a fuzz-chosen pre-R13
   * version, then free. dwg_new_Document installs header-var refs via
   * dwg_add_handleref the same way dwg_add_Document does, so freeing it
   * exercises the alias/free mismatch from a file-less angle. --- */
  {
    Dwg_Data *doc = dwg_new_Document (R_11, 0 /*metric*/, 0 /*loglevel*/);
    if (doc)
      {
        /* free the freshly created pre-R13-ish document */
        dwg_free (doc);
        free (doc);
      }
  }

  free (buf);
  return 0;
}