/*****************************************************************************/
/* H3 sibling harness: free_preR13_object double-free via preR13 tables.    */
/* Route: build an AC1009 (preR13) container with populated block/layer/    */
/* style/ltype table descriptors, decode it, then exercise the dwg_free     */
/* teardown path TWICE (idempotence oracle). The accepted set drives        */
/* dwg_decode+dwg_free generically; this harness additionally re-encodes    */
/* the decoded document via dwg_encode (a project entry point not in the    */
/* already-called list) to force a second, distinct route through the        */
/* object/table teardown region before the final free.                      */
/*****************************************************************************/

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

/* Minimum bytes we need to carve the controlling preR13 table fields. */
#define HDR_MAGIC_LEN 6   /* "AC1009" */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 32)
        return 0;

    /* Build the variant container in the harness: force the preR13 (AC1009)
       dialect so decode_preR13 / free_preR13_object are the teardown path,
       regardless of what magic the mutated input carries. We keep the
       bytes-to-API mapping identical to the reference harness (raw buffer,
       no length prefix, no re-encoding), just splicing a fixed magic over
       the first 6 bytes so the fuzzer starts inside the right dialect.

       Everything after the magic (the preR13 header vars, the table
       section descriptors: size/nr/address for block/layer/style/ltype,
       and the entity ranges) is left entirely under fuzzer control so the
       controlling fields (num entries, addresses, 0xffffffff section
       fields) span the whole range and can drive dwg_add_handleref /
       dwg_new_ref into the internal error-path free. */
    unsigned char *buf = (unsigned char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* preR13 magic that selects decode_preR13 and the preR13 free helpers. */
    static const char magic[HDR_MAGIC_LEN] = { 'A','C','1','0','0','9' };
    memcpy(buf, magic, HDR_MAGIC_LEN);
    /* A trailing space after the version string is what the real preR13
       files carry (the PoC had "AC1010 ..."); keep that shape. */
    if (size > HDR_MAGIC_LEN)
        buf[HDR_MAGIC_LEN] = ' ';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode(&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
    {
        /* Decoder may already have torn down internally on the error path
           (the whole point of this bug). Match the reference harness: it
           still calls dwg_free here, which is exactly the second teardown
           that double-frees preR13 table-entry strings in free_preR13_object. */
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* New route: drive the decoded document back through the encoder, a
       project entry point not exercised by the accepted set. This walks the
       same preR13 table entries/objects that the teardown later frees, and
       on a non-idempotent / stale-pointer document it exposes use-after the
       internal error-path free before we even reach dwg_free again. */
    {
        Bit_Chain out_dat = { NULL, 0, 0, 0, 0 };
        bit_chain_set_version(&out_dat, &dat);
        /* Encode into the preR13 dialect; let the library allocate the chain. */
        (void)dwg_encode(&dwg, &out_dat);
        if (out_dat.chain)
            free(out_dat.chain);
    }

    /* Final teardown. If decode succeeded but the object/table arrays were
       left in a state that an internal error-path free already visited, this
       is the second dwg_free that double-frees via free_preR13_object. */
    dwg_free(&dwg);

    free(buf);
    return 0;
}