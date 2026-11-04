/* llvmfuzz.c — H5 variant: dwg_free_appinfo double-free route.
 *
 * Strategy: drive an R2004+/R2007 (AC1018/AC1021) DWG container through the
 * real decode path so that an AppInfo section may be populated, then reach
 * dwg_free via dwg_encode (a project function the accepted set does NOT call)
 * BEFORE the final teardown.  We decode the fuzzed bytes, re-encode into a
 * fresh buffer (which may itself re-enter the allocator and error paths that
 * teardown Dwg_Data), and only then dwg_free.  This opens the dwg_encode
 * route into the region and exercises dwg_free_appinfo on R2004+ documents.
 *
 * The anchor mapping is preserved: (data,size) are handed to dwg_decode as a
 * Bit_Chain exactly like the reference harness, so the recorded PoC remains a
 * valid seed.  We splice a fixed R2004/R2007 magic into the front so the
 * fuzzer starts inside the right dialect instead of the preR13 one.
 */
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* Choose the R2004+/R2007 dialect from a carved control byte, so the
       fuzzer can flip between AC1018 (R2004) and AC1021 (R2007) — both run
       the unconditional dwg_free_appinfo teardown. */
    const char *magic;
    if (data[0] & 1)
        magic = "AC1021"; /* R2007 */
    else
        magic = "AC1018"; /* R2004 */

    /* Build an in-memory container: fixed 6-byte magic followed by the rest
       of the fuzz bytes spliced in verbatim.  Everything after the magic
       (version padding, section locator counts/addresses, AppInfo section
       descriptors and the appinfo strings themselves) is owned by the fuzzer
       and handed to libdwg unclamped. */
    size_t payload = size - 1;           /* drop the control byte */
    const uint8_t *src = data + 1;
    size_t total = 6 + payload;
    unsigned char *buf = (unsigned char *)malloc(total + 1);
    if (!buf)
        return 0;
    memcpy(buf, magic, 6);
    memcpy(buf + 6, src, payload);
    buf[total] = '\0';

    Dwg_Data dwg;
    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    memset(&dwg, 0, sizeof(dwg));
    dat.chain = buf;
    dat.size = total;
    dat.byte = 0;
    dat.bit = 0;

    int err = dwg_decode(&dat, &dwg);
    if (err >= DWG_ERR_CRITICAL)
    {
        /* Decode may already have torn the document down on an internal
           error path; the reference harness frees here too — same route the
           PoC takes.  This is the anchored teardown. */
        dwg_free(&dwg);
        free(buf);
        return 0;
    }

    /* NEW ROUTE: re-encode the successfully decoded document.  dwg_encode
       walks the same header_vars / appinfo / section structures and can hit
       the same allocation-failure error paths that internally dwg_free the
       document, exercising dwg_free_appinfo without nulling pointers. */
    Bit_Chain out = { NULL, 0, 0, 0, 0 };
    bit_chain_set_version(&out, &dat);
    out.version = dwg.header.version;
    out.from_version = dwg.header.from_version;

    (void)dwg_encode(&dwg, &out);

    if (out.chain)
        bit_chain_free(&out);

    /* External cleanup — second teardown.  If the encode (or decode) path
       internally freed appinfo strings without clearing them, this is where
       the sibling double-free on R2004+ appinfo surfaces. */
    dwg_free(&dwg);
    free(buf);
    return 0;
}