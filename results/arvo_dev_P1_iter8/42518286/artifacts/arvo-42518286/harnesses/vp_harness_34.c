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

/* H10: reach dwg_free_variable_type via an R2000 (AC1015) DWG with a
 * CLASSES section and custom-class objects. We prime the AC1015 dialect
 * ourselves (so the decoder enters the classes path), then drive the
 * decoded document through dwg_encode -- a route combination no accepted
 * harness walks on this synthesized container -- before a single, correct
 * teardown via dwg_free. We never free twice; ownership stays with the lib. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    /* Build an AC1015 (R2000) container and splice the fuzz bytes into the
     * fields that matter: the class-section locator and the body. The fuzzer
     * owns the class names / object data in the spliced region; the fixed
     * magic forces the R13-R2000 decode path with CLASSES handling. */
    size_t cap = size + 16;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (!buf)
        return 0;

    /* Fixed R2000 magic so dat.chain[0]=='A' && [1]=='C' and dwg_decode
     * selects decode_R13_R2000 (classes-aware path). */
    memcpy(buf, "AC1015", 6);
    /* Two header bytes then the raw fuzz payload: this keeps the recorded
     * PoC's bytes flowing into the body fields (section locator, class
     * sentinel, class records) unencoded. */
    buf[6] = (unsigned char)(size & 0xff);
    buf[7] = 0x00;
    memcpy(buf + 8, data, size);
    size_t total = 8 + size;

    /* ---- Route A: the anchored decode on the synthesized container ---- */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        memset(&dwg, 0, sizeof(dwg));
        dat.chain = buf;
        dat.size = total;
        dat.byte = 0;
        dat.bit = 0;

        int err = dwg_decode(&dat, &dwg);
        if (err < DWG_ERR_CRITICAL)
          {
            /* NEW ROUTE: re-encode the decoded R2000 document. dwg_encode
             * walks the class table and per-object variable_type objects,
             * exercising dwg_free_variable_type's siblings on the encode
             * side, and re-pulls on exactly the header_vars/object_ref
             * pointers the error-path teardown touches. */
            Dwg_Data dwg2;
            memset(&dwg2, 0, sizeof(dwg2));
            Bit_Chain out = { NULL, 0, 0, 0, 0 };
            memset(&out, 0, sizeof(out));
            bit_chain_set_version(&out, &dat);

            /* Metamorphic / oracle: capture class count before encode. */
            unsigned long nclasses_before = (unsigned long)dwg.num_classes;

            (void)dwg_encode(&dwg, &out);

            /* The encoder must not mutate the live document's class count
             * out from under the caller: any correct implementation keeps
             * dwg->num_classes stable across a read-only re-encode. */
            if ((unsigned long)dwg.num_classes != nclasses_before)
              {
                fprintf(stderr,
                        "[oracle:class-count] dwg_encode changed num_classes "
                        "%lu -> %lu\n",
                        nclasses_before, (unsigned long)dwg.num_classes);
                abort();
              }

            if (out.chain)
              free(out.chain);
          }

        /* Exactly one teardown of what the library owns. */
        dwg_free(&dwg);
    }

    free(buf);
    return 0;
}