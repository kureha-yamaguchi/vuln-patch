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

/* H10: dwg_free_variable_type / dwg_free idempotence on an R2000 (AC1015)
 * container with a CLASSES section.
 *
 * Root cause under test: dwg_free is not idempotent. The dwg_free_*
 * helpers and dwg_free_object/dwg_free_variable_type free pointers
 * without NULLing them. After an internal error-path dwg_free, a second
 * external dwg_free double-frees. This harness drives an AC1015 document
 * through dwg_decode (a path the preR13-focused siblings do not take),
 * then exercises dwg_free twice and checks the idempotence contract.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need enough bytes to form a header plus class-section controlling
       fields that the fuzzer owns. */
    if (size < 16)
        return 0;

    /* Build the AC1015 (R2000) container in the harness: fixed magic so
       dwg_decode takes the R13_R2000 branch, then splice fuzz bytes into
       the fields that matter (class section locator / counts / names). */
    size_t buflen = size + 8;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;

    /* 6-byte version magic selects the dialect. AC1015 == R2000 => the
       R13_R2000 decode path, which dispatches classes through
       dwg_free_variable_type on teardown. */
    memcpy(buf, "AC1015", 6);

    /* Everything after the magic is fuzzer-owned: this is where the class
       section locator, the class sentinel, the class count (>= 500 to hit
       the custom-class dispatch) and the per-class name/dxfname strings
       live. Give the fuzzer the whole range unclamped. */
    memcpy(buf + 6, data + 6 <= data + size ? data + 6 : data, 0);
    /* copy the remaining original bytes verbatim after the magic, keeping
       the PoC's bytes-to-API mapping (no re-encoding, no length prefix) */
    memcpy(buf + 6, data + 6 <= data + size ? data + 6 : data,
           (size > 6) ? (size - 6) : 0);
    /* pad tail with a little slack so truncated locators still parse into
       controlled 0-fields rather than reading past the buffer */
    memset(buf + 6 + ((size > 6) ? (size - 6) : 0), 0,
           buflen - (6 + ((size > 6) ? (size - 6) : 0)));
    buf[buflen] = '\0';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size  = buflen;
    dat.byte  = 0;
    dat.bit   = 0;

    int err = dwg_decode(&dat, &dwg);

    if (err >= DWG_ERR_CRITICAL)
    {
        /* Decoder bailed; it may already have run an internal dwg_free on
           the error path. The outer caller still frees. This is exactly
           the double-free sequence from the root cause. */
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* Successful (or partial) decode of an AC1015 doc with classes.
       First teardown: walks objects (dwg_free_object ->
       dwg_free_variable_type for custom classes) and frees the class
       table. */
    dwg_free(&dwg);

    /* ORACLE: dwg_free must leave the document in a state where a second
       call is a safe no-op. A correct (idempotent) implementation zeroes
       num_objects / num_classes / num_object_refs and NULLs the freed
       arrays. If it did not, the second dwg_free below would double-free.
       Report the contract violation explicitly so a fix that merely
       suppressed the reported symptom is still caught. */
    if (dwg.num_objects != 0 || dwg.num_classes != 0
        || dwg.num_object_refs != 0)
    {
        fprintf(stderr,
                "[oracle:dwg_free_idempotence] dwg_free left non-zero "
                "counts: num_objects=%u num_classes=%u num_object_refs=%u\n",
                (unsigned)dwg.num_objects,
                (unsigned)dwg.num_classes,
                (unsigned)dwg.num_object_refs);
        abort();
    }

    if (dwg.dwg_class != NULL || dwg.object != NULL
        || dwg.object_ref != NULL)
    {
        fprintf(stderr,
                "[oracle:dwg_free_idempotence] dwg_free left dangling "
                "array pointers: dwg_class=%p object=%p object_ref=%p\n",
                (void *)dwg.dwg_class,
                (void *)dwg.object,
                (void *)dwg.object_ref);
        abort();
    }

    /* Second teardown: on a correctly idempotent build this is a no-op.
       On the vulnerable build (or an incompletely-fixed one) this
       re-walks the class table and re-frees through dwg_free_variable_type,
       double-freeing the same class/object strings. */
    dwg_free(&dwg);

    free(buf);
    return 0;
}