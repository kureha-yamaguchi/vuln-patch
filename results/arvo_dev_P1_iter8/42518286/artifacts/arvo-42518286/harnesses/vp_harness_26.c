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
#include "out_dxf.h"
#include "in_json.h"
#include "out_json.h"
#include "in_dxf.h"

/* H8: open the dwg_add_Document route into the dwg_free region.
 *
 * dwg_add_Document is a public entry point (dwg_api.c) that no accepted
 * harness calls.  Internally it calls dwg_add_handleref -> dwg_new_ref,
 * whose allocation-failure path tears down the document with dwg_free()
 * and returns.  We then call dwg_free() again from the harness: if the
 * teardown is not idempotent the same handle-ref / header-var pointers
 * are double-freed -- the same root cause as the preR13 PoC, but reached
 * through the document-construction API rather than the preR13 decoder.
 *
 * Preconditions (learned from earlier rejects):
 *   - dwg_add_Document must receive a VALID, supported dialect version,
 *     otherwise it NULL-derefs on a fresh document (harness misuse, not
 *     the bug).  We therefore select from an explicit list of real
 *     Dwg_Version_Type enumerators.
 *   - We must NOT push a freshly-built or version-overridden document
 *     through dwg_encode (that SEGVs encode_preR13_section_hdr on
 *     inconsistent header state).
 *   - We must NOT drive the DXF header parser with a hostile $ACADVER
 *     (dxf_header_read calls exit()).  So any DXF we feed pins $ACADVER
 *     to a known-good literal.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    /* Select a valid supported dialect from the fuzz bytes.  These are
       real enumerators from Dwg_Version_Type in dwg.h. */
    static const Dwg_Version_Type dialects[] = {
        R_13, R_14, R_2000, R_2004, R_2007, R_2010, R_2013, R_2018,
        R_9, R_10, R_11
    };
    const unsigned ndial = (unsigned)(sizeof(dialects) / sizeof(dialects[0]));
    Dwg_Version_Type version = dialects[data[0] % ndial];

    /* imperial flag / modelspace flag carved from the fuzz bytes */
    unsigned char imperial = (data[1] & 1);
    unsigned char canonical = (data[1] >> 1) & 1;

    /* ---- Route 1: dwg_add_Document (new public entry point) ---------- */
    {
        Dwg_Data dwg;
        memset (&dwg, 0, sizeof (dwg));

        /* dwg_add_Document(dwg, imperial, version, canonical):
           builds a minimal document, allocating handle-refs via
           dwg_add_handleref -> dwg_new_ref.  On its internal failure
           path it calls dwg_free(dwg) itself. */
        (void) dwg_add_Document (&dwg, (int)imperial, version, (int)canonical);

        /* Second teardown from the caller: this is the double-free
           probe.  If dwg_add_Document already freed internally and did
           not leave the Dwg_Data in a re-freeable (NULLed) state, this
           dwg_free re-frees the same header-var / object-ref pointers. */
        dwg_free (&dwg);
    }

    /* ---- Route 2: anchor on the recorded PoC via dwg_decode ----------
       Keep the reference harness's byte-to-API mapping so the seeded PoC
       (AC1010 ...) still reaches the preR13 decode / dwg_free teardown.
       We only enter this when the input really looks like a DWG. */
    if (size > 2 && data[0] == 'A' && data[1] == 'C')
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size  = size;

        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
        {
            dwg_free (&dwg);
            return 0;
        }
        dwg_free (&dwg);
    }

    return 0;
}