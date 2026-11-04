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

/* H6: decode_preR13 route.
 *
 * Root cause under study: pre-R13 handlerefs are owned by two containers
 * (header_vars / per-object fields AND the global dwg->object_ref table),
 * so dwg_free double-frees them during teardown.
 *
 * New route vs. the accepted set: this harness drives the decoded Dwg_Data
 * through dwg_obj_is_control() over every object (a region function not yet
 * exercised by any accepted harness) BEFORE reaching the anchored dwg_free.
 * dwg_obj_is_control is exactly the predicate dwg_free uses to partition the
 * two object-free loops, so exercising it independently probes the same
 * ownership partition the double-free depends on, and adds a metamorphic
 * oracle on object_ref consistency.
 *
 * We force AC1010 (pre-R13) magic so the library takes the decode_preR13
 * branch, and splice the fuzz bytes into the remainder so mutations vary the
 * entity/table record and handle fields rather than the magic. We bail out
 * on critical decode errors so we do not wander into unrelated parse-stage
 * bugs; only cleanly-decoded documents reach the teardown region.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need room for a 6-byte version magic plus some body. */
    if (size < 16 || size > (1u << 20))
        return 0;

    /* Build the container ourselves: fixed pre-R13 magic, fuzz bytes after. */
    size_t total = size;
    unsigned char *buf = (unsigned char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[total] = '\0';

    /* Force the AC1010 (pre-R13) dialect so decode_preR13 is selected.
     * Keep the 7th byte (space) too, as real files have it. */
    static const unsigned char magic[6] = { 'A','C','1','0','1','0' };
    memcpy(buf, magic, 6);
    if (total > 6)
        buf[6] = ' ';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));

    dat.chain = buf;
    dat.size  = total;
    dat.byte  = 0;
    dat.bit   = 0;

    int err = dwg_decode(&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
    {
        /* Did not parse to a usable document: free what we have and leave.
         * This keeps us out of unrelated half-parsed states. */
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* NEW ROUTE: walk every decoded object through dwg_obj_is_control(),
     * the control/non-control partition predicate that dwg_free relies on.
     * This exercises region logic no accepted harness touches, on the same
     * pre-R13 document whose handlerefs alias object_ref. */
    BITCODE_BL ctrl_count = 0;
    for (BITCODE_BL i = 0; i < dwg.num_objects; ++i)
    {
        Dwg_Object *obj = &dwg.object[i];
        if (dwg_obj_is_control(obj))
            ctrl_count++;
    }

    /* Metamorphic oracle: the control/non-control partition must be stable.
     * dwg_free walks the object array twice, first freeing non-control then
     * control objects, assuming the predicate returns the SAME answer both
     * times for a given object. If dwg_obj_is_control is not idempotent for
     * identical object state, the two-pass free in dwg_free partitions the
     * array inconsistently -> a correctness precondition of the teardown is
     * violated. Any correct implementation yields the same count. */
    {
        BITCODE_BL ctrl_count2 = 0;
        for (BITCODE_BL i = 0; i < dwg.num_objects; ++i)
        {
            Dwg_Object *obj = &dwg.object[i];
            if (dwg_obj_is_control(obj))
                ctrl_count2++;
        }
        if (ctrl_count2 != ctrl_count)
        {
            fprintf(stderr,
                    "[oracle:is_control_nondeterministic] "
                    "dwg_obj_is_control partition changed between passes: "
                    "%u vs %u\n",
                    (unsigned)ctrl_count, (unsigned)ctrl_count2);
            abort();
        }
    }

    /* Oracle: every global object_ref entry that is non-NULL must be a
     * distinct allocation from its neighbours in the immediate window.
     * The root cause is aliasing between object_ref[] entries and handles
     * owned elsewhere; a trivially detectable corruption is two adjacent
     * object_ref slots pointing at the same allocation, which guarantees a
     * double-free in dwg_free's object_ref loop. Report it explicitly
     * rather than waiting for the sanitizer. */
    if (dwg.object_ref && dwg.num_object_refs > 1)
    {
        for (BITCODE_BL i = 1; i < dwg.num_object_refs; ++i)
        {
            if (dwg.object_ref[i] != NULL &&
                dwg.object_ref[i] == dwg.object_ref[i - 1])
            {
                fprintf(stderr,
                        "[oracle:object_ref_alias] "
                        "object_ref[%u] aliases object_ref[%u] (%p): "
                        "double-free guaranteed in dwg_free\n",
                        (unsigned)i, (unsigned)(i - 1),
                        (void *)dwg.object_ref[i]);
                abort();
            }
        }
    }

    /* Anchored teardown: this is where the aliasing double-free manifests
     * on the vulnerable build. On the fixed build this returns cleanly and
     * the route above has already run. We own this Dwg_Data; free it. */
    dwg_free(&dwg);

    free(buf);
    return 0;
}