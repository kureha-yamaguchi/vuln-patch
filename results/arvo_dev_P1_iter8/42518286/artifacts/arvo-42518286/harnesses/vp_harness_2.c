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

/*
 * H2: dwg_free_object double-free root cause.
 *
 * We drive a preR13 (AC1009/AC1010) container through the real public
 * dwg_decode API. The container is built in-harness: a fixed preR13 magic
 * plus header fields spliced from the fuzz bytes so that entities_start/
 * entities_end point inside the buffer (objects get added) while the table
 * section counts/addresses are fuzzer-owned (left at ranges that can be
 * 0xffffffff, violating dwg_add_Document/dwg_add_handleref assumptions).
 *
 * On the internal error path dwg_new_ref tears down the whole Dwg_Data via
 * dwg_free() and returns NULL, but the decoder does not mark the document
 * as freed. Our SINGLE external dwg_free() (exactly mirroring the reference
 * harness: one free, never two) then walks the same object array a second
 * time -> dwg_free_object double-free.
 *
 * Critically we call dwg_free exactly once ourselves; the first free must
 * come from inside the library, not from us.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least enough to form a preR13 magic + header field region. */
    if (size < 16)
        return 0;

    /* Build an in-memory DWG container. We fix the preR13 magic so the
       library takes decode_preR13 unconditionally, and splice the fuzz
       bytes into the header/table region. */
    size_t buflen = size + 8;
    unsigned char *buf = (unsigned char *)malloc(buflen + 1);
    if (!buf)
        return 0;

    /* Fixed preR13 magic. "AC1009\0\0" selects the preR13 decode path.
       (The reference harness dispatches on chain[0]=='A' && chain[1]=='C'.) */
    memcpy(buf, "AC1009\0", 7);
    buf[7] = '\0';

    /* Remaining header/table bytes are entirely fuzzer-owned: entities_start/
       entities_end, table section addresses and counts live here. Giving the
       fuzzer the whole range lets it steer entities-present + absurd table
       counts (e.g. 0xffffffff) that reach the handleref failure path. */
    memcpy(buf + 8, data, size);
    buf[buflen] = '\0';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));

    dat.chain = buf;
    dat.size = buflen;
    dat.byte = 0;
    dat.bit = 0;

    /* Only the DWG path matters for this hypothesis (AC magic). */
    if (dat.size > 2 && dat.chain[0] == 'A' && dat.chain[1] == 'C')
      {
        /* dwg_decode may internally tear down the document via the
           dwg_new_ref error path. We then free exactly once, just like the
           reference harness, so any crash is the library's double-free,
           not caller misuse. */
        int err = dwg_decode(&dat, &dwg);
        (void)err;
        /* Single, unconditional teardown. Mirrors the reference harness's
           lone dwg_free call. If the library already freed internally and
           failed to invalidate the object array, this second (first for us)
           dwg_free exposes the double-free. */
        dwg_free(&dwg);
      }

    free(buf);
    return 0;
}