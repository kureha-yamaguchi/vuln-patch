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

/* H3: drive the preR13 (AC1010) decode -> dwg_add_Document/dwg_add_handleref ->
   dwg_new_ref path, then re-encode the decoded document (a public entry point
   NOT exercised by the covered harnesses) so the writer walks the same
   object_ref / header-var handref aliases before dwg_free releases them.
   This opens a new route (dwg_encode) into the same region and tests whether
   the ownership assumption on dwg_new_ref'd handrefs holds across encode+free. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    Bit_Chain out = { NULL, 0, 0, 0, 0 };

    /* Need the AC10xx magic to take the DWG path; splice fuzz bytes into the
       header fields the fuzzer owns.  Build the container ourselves so we start
       inside the preR13 dialect instead of waiting for mutation to find it. */
    if (size < 8)
        return 0;

    /* Scaffold: fixed "AC1010" preR13 magic, then let the fuzzer own the rest
       (the handle fields parsed in header_variables_r11.spec, the 0xffffffff
       handrefs in the PoC, etc.).  Copy into a NUL-terminated buffer. */
    size_t buflen = size;
    unsigned char *buf = (unsigned char *)malloc (buflen + 1);
    if (!buf)
        return 0;
    memcpy (buf, data, buflen);
    buf[buflen] = '\0';

    /* Force the preR13 version magic in the first 6 bytes so decode_preR13 and
       its dwg_add_Document -> dwg_add_handleref -> dwg_new_ref path runs. */
    if (buflen >= 6)
        memcpy (buf, "AC1010", 6);

    memset (&dwg, 0, sizeof (dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    /* Must look like a DWG to dwg_decode (first two bytes 'A','C'). */
    if (!(dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C'))
      {
        free (buf);
        return 0;
      }

    if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
      {
        dwg_free (&dwg);
        free (buf);
        return 0;
      }

    /* NEW ROUTE: re-encode the decoded document.  The encoder walks the global
       object_ref array and the (aliased) preR13 header handrefs that
       dwg_new_ref produced; doing this before the free exercises the same
       ownership assumption from a path the covered harnesses never take. */
    memset (&out, 0, sizeof (out));
    bit_chain_set_version (&out, &dat);
    /* Try a couple of output versions so the encoder's handref/object_ref
       traversal runs even when the input version is unusual. */
    out.version = dwg.header.version;
    out.from_version = dwg.header.from_version;

    (void)dwg_encode (&dwg, &out);

    if (out.chain)
      {
        free (out.chain);
        out.chain = NULL;
      }

    /* Finally the anchored teardown: dwg_free walks object_ref and
       dwg_free_preR13_header_vars / dwg_free_object for the same handrefs. */
    dwg_free (&dwg);
    free (buf);
    return 0;
}