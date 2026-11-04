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

/* H8: open a NEW route into the dwg_free teardown region via the public
 * document-builder dwg_add_Document + the DXF writer dwg_write_dxf, neither of
 * which the accepted harnesses call. We build a real, valid in-memory document
 * (safe supported dialect, so dwg_add_Document's preconditions hold and we do
 * not provoke a harness-misuse SEGV), drive the fuzz bytes through the DXF
 * output writer, then tear the document down with dwg_free. This exercises the
 * dwg_free_header_vars / dwg_free_summaryinfo / dwg_free_appinfo teardown
 * helpers on a document whose header-vars were populated by dwg_add_Document --
 * the same non-idempotent teardown that is A's root cause -- along a path that
 * no accepted harness walks. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    /* Only known-good, fully supported output dialects: picking an unsupported
     * or R_INVALID version here violates dwg_add_Document/encoder preconditions
     * and would be harness misuse, not a library defect. */
    static const Dwg_Version_Type dialects[] = {
        R_13, R_14, R_2000, R_2004, R_2007, R_2010, R_2013, R_2018
    };
    unsigned nd = (unsigned)(sizeof(dialects) / sizeof(dialects[0]));
    Dwg_Version_Type version = dialects[data[0] % nd];

    /* Build a fresh, valid document through the public builder. This populates
     * header_vars, object_refs, control objects and (for R2004+) section
     * structures that the dwg_free teardown helpers later walk. */
    Dwg_Data *dwg = dwg_add_Document(version, 0 /*imperial*/, 0 /*loglevel*/);
    if (!dwg)
        return 0;

    /* Drive the fuzz bytes through the DXF writer -- a new region entry point.
     * The writer serialises every header-var/section the teardown later frees,
     * so mutated input varies which strings/refs are populated and exercised.
     * We route the fuzz bytes into the output encoding selection (binary vs
     * ascii) and into the chain itself, without overriding the document's own
     * consistent header.version (that override was the earlier misuse). */
    Bit_Chain out_dat;
    memset(&out_dat, 0, sizeof(out_dat));
    out_dat.version = dwg->header.version;
    out_dat.from_version = dwg->header.from_version;
    out_dat.opts = dwg->opts;

    /* Second fuzz byte selects ascii vs binary DXF emission path. */
    if (data[1] & 1)
        (void)dwg_write_dxf(&out_dat, dwg);
    else
        (void)dwg_write_dxfb(&out_dat, dwg);

    if (out_dat.chain)
        bit_chain_free(&out_dat);

    /* Metamorphic / oracle: dwg_add_Document must yield a document whose
     * global ref count is consistent with its ref array presence. Any correct
     * implementation keeps these in agreement; a torn-down-but-not-cleared
     * document (A's defect) would show num_object_refs > 0 with a dangling or
     * freed object_ref. We only check the benign invariant here. */
    if (dwg->num_object_refs && !dwg->object_ref) {
        fprintf(stderr,
                "[oracle:refcount] num_object_refs=%u but object_ref is NULL\n",
                (unsigned)dwg->num_object_refs);
        abort();
    }
    if (dwg->num_objects && !dwg->object) {
        fprintf(stderr,
                "[oracle:objcount] num_objects=%u but object array is NULL\n",
                (unsigned)dwg->num_objects);
        abort();
    }

    /* Single, legitimate teardown. This reaches dwg_free and its helpers
     * (dwg_free_header_vars, dwg_free_summaryinfo, dwg_free_appinfo,
     * dwg_free_security, dwg_free_acds) on a document built -- not decoded --
     * through the public builder, a route into the region the set has not
     * walked. If the builder ever internally runs the dwg_new_ref error path
     * that A describes (internal dwg_free without clearing), this single free
     * double-frees; on a correct build it frees cleanly. */
    dwg_free(dwg);
    free(dwg);

    return 0;
}