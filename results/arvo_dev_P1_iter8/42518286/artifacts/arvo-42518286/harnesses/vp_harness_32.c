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

/* H10: R2000 (AC1015) DWG with a CLASSES section and custom-class objects.
 * Route: dwg_decode on an AC1015 container whose class/section fields are
 * fuzzer-controlled; on the internal error path a failed dwg_new_ref tears
 * the document down with dwg_free() and returns. We then interrogate the
 * resulting state: a correct API leaves a decoded-or-failed document safe to
 * free exactly once. We free it exactly once (as dwg_read_file's caller
 * would), driving dwg_free_object -> dwg_free_variable_type over any
 * populated class objects. If the library's own internal teardown already
 * ran but did not invalidate the object/class arrays, that single free
 * double-frees -- which is the library defect, not harness misuse.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Minimum room for an AC1015 header scaffold + some fuzzer payload. */
    if (size < 32)
        return 0;

    /* Build the R2000 container in the harness so the fuzzer starts inside
     * the right dialect. We emit a fixed AC1015 version magic, then splice
     * the fuzz bytes into the fields that drive the CLASSES section locator,
     * class sentinel and class records. We do NOT clamp the controlling
     * fields: the fuzzer owns the section addresses, class count and names. */
    size_t total = size + 6;
    unsigned char *buf = (unsigned char *)malloc (total + 1);
    if (!buf)
        return 0;

    /* Fixed version magic selecting the R13_R2000 decode path. */
    memcpy (buf, "AC1015", 6);
    /* Everything after the magic is fuzzer-controlled: codepage byte,
     * section locator records (addresses + sizes, incl. the CLASSES
     * section), class area sentinel, class count (number >= 500 wanted)
     * and the per-class records (appname/cppname/dxfname strings + object
     * data). These are exactly the fields that make dwg_add_handleref ->
     * dwg_new_ref fail and whose class objects go through
     * dwg_free_variable_type during teardown. */
    memcpy (buf + 6, data, size);
    buf[total] = '\0';

    Dwg_Data dwg;
    Bit_Chain dat;
    memset (&dwg, 0, sizeof (dwg));
    memset (&dat, 0, sizeof (dat));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode (&dat, &dwg);

    /* Oracle: after any decode outcome, the document must be in a state that
     * the public API supports being freed exactly once. If an internal
     * error-path dwg_free already ran but left object_ref non-NULL with a
     * non-zero count AND an object array that still references freed fields,
     * the single teardown below will double-free. We cannot observe the
     * freedness directly, but we can detect the inconsistency the root cause
     * leaves behind: a critical decode error that nonetheless reports live
     * objects/refs. Report it as an oracle finding so a fix that merely
     * suppresses the ASAN symptom but leaves the state inconsistent is
     * still caught. */
    if (err >= DWG_ERR_CRITICAL)
      {
        if ((dwg.num_object_refs != 0 && dwg.object_ref == NULL) ||
            (dwg.num_objects != 0 && dwg.object == NULL))
          {
            fprintf (stderr,
                     "[oracle:dwgfree-state] critical decode left "
                     "inconsistent counts: num_objects=%u object=%p "
                     "num_object_refs=%u object_ref=%p\n",
                     (unsigned)dwg.num_objects, (void *)dwg.object,
                     (unsigned)dwg.num_object_refs, (void *)dwg.object_ref);
            abort ();
          }
      }

    /* Single, legitimate teardown -- exactly what dwg_read_file's caller
     * does. This drives dwg_free_object dispatch (and for R2000 class
     * objects, dwg_free_variable_type / dwg_free_variable_no_class) over the
     * populated CLASSES table. If the library's internal error path already
     * freed these pointers without NULLing them, this one free double-frees
     * them -- the H10 sibling of the original bug. */
    dwg_free (&dwg);

    free (buf);
    return 0;
}