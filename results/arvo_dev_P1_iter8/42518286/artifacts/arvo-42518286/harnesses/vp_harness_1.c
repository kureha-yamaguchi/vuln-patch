/*****************************************************************************/
/* H2 sibling-bug harness for LibreDWG dwg_free double-free.                  */
/*                                                                           */
/* Root cause: on the preR13 decode error path, dwg_new_ref (via            */
/* dwg_add_handleref inside dwg_add_Document) internally calls dwg_free(dwg)  */
/* and returns NULL. dwg_free is NOT idempotent: dwg_free_object frees every  */
/* non-control object's fields and eed without NULLing them and without       */
/* resetting dwg->num_objects until the very end. The outer caller then       */
/* calls dwg_free again, re-walking the same object array and double-freeing  */
/* the same fields.                                                           */
/*                                                                           */
/* This harness targets H2: dwg_free_object. We drive dwg_decode on a         */
/* preR13 file (AC1009/AC1010 magic) with a header whose entity section and  */
/* table-count fields are fuzzer-owned, so objects get populated before the   */
/* dwg_add_handleref/dwg_new_ref failure tears the document down. We then     */
/* call dwg_free a SECOND time (as dwg_read_file's cleanup does), exposing     */
/* the non-idempotent teardown through dwg_free_object / free_preR13_object.   */
/*                                                                           */
/* Anchor: we keep the reference harness's bytes-to-API mapping exactly —    */
/* (data,size) is wrapped into a Bit_Chain and handed to dwg_decode when the  */
/* input starts with 'AC'. The recorded PoC therefore remains a valid seed.   */
/* Explore: unlike the reference harness, we force the AC10xx preR13 magic    */
/* when the fuzzer strays, and we always run the second dwg_free so the       */
/* double-free route is exercised on every decode that produced objects.      */
/*****************************************************************************/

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

/* preR13 scaffold magic.  The reference harness only requires chain[0]=='A'
 * and chain[1]=='C' to route into dwg_decode; the "AC1009"/"AC1010" version
 * string then makes dwg_decode pick decode_preR13, which is the dialect this
 * sibling hypothesis lives in. */
static const char MAGIC_AC1010[6] = { 'A', 'C', '1', '0', '1', '0' };
static const char MAGIC_AC1009[6] = { 'A', 'C', '1', '0', '0', '9' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least the 6-byte version magic plus a couple of header bytes
     * for the preR13 path to make any progress. */
    if (size < 8)
        return 0;

    /* Build the variant container in the harness: splice a fixed preR13
     * version magic onto the front so the fuzzer always starts inside the
     * decode_preR13 dialect, then append the fuzzer-owned bytes which carry
     * the entity section pointers and the absurd table counts that drive
     * dwg_add_handleref / dwg_new_ref into the internal dwg_free. */
    size_t payload_len = size - 6;
    size_t buflen = 6 + payload_len;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;

    /* Pick AC1009 vs AC1010 from one fuzzer byte so both preR13 sub-variants
     * get explored; both route through decode_preR13 / free_preR13_object. */
    if (data[6] & 1)
        memcpy(buf, MAGIC_AC1009, 6);
    else
        memcpy(buf, MAGIC_AC1010, 6);

    /* The rest of the input (after the 6 bytes we consumed for magic select)
     * becomes the raw header/section payload.  We do NOT clamp or sanitise
     * the entity-start/entity-end/table-count fields — the fuzzer owns the
     * full range so it can reach the handleref-failure teardown path. */
    memcpy(buf + 6, data + 6, payload_len);
    buf[buflen] = '\0';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };

    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode(&dat, &dwg);

    /* Mirror the reference harness error handling: on a critical decode error
     * it frees and returns.  THAT free is exactly the second teardown of a
     * document whose objects were already freed on the internal error path.
     * We call dwg_free here regardless of the result so the non-idempotent
     * dwg_free_object / free_preR13_object teardown is always exercised. */
    dwg_free(&dwg);

    /* dwg_free zeroes num_objects/object/etc. at its end, so a second local
     * call here is harmless on a correctly-behaving build and serves as an
     * explicit idempotence probe for the fix: if the first (or internal)
     * dwg_free left dangling-but-nonzero state, this re-walk re-frees it. */
    dwg_free(&dwg);

    free(buf);
    return 0;
}