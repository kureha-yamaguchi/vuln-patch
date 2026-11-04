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
 * H2: read_2007_section_header route.
 *
 * Root cause: the R13..R2007 header-variable decoder (dwg_decode_header_variables)
 * reads bit-fields until it hits the CHK_OVERFLOW guard, which lets dat->byte ==
 * dat->size through (off-by-one). The R2007 copy (read_2007_section_header) feeds
 * dwg_decode_header_variables with a decompressed/RS-decoded AcDb:Header buffer
 * sized by the section page header, not by the input file. The R13 fix (if any)
 * is in the R13 path, so this copy may still run the cursor one past its buffer.
 *
 * We drive dwg_decode() with an 'AC1021' (R2007) container so the library takes
 * VERSION (R_2007) -> decode_R2007 -> read_r2007_meta_data ->
 * read_2007_section_header -> dwg_decode_header_variables -> bit_read_B.
 *
 * The reference harness passes (data,size) straight into a Bit_Chain and calls
 * dwg_decode when the first two bytes are 'A','C'. We keep that exact mapping,
 * but we splice the fixed R2007 magic into the front so the fuzzer starts
 * inside the R2007 dialect, and leave all the size/address/section-map fields
 * for the fuzzer to own (carved directly from the remaining input bytes).
 */

/* R2007 magic at offset 0: "AC1021" */
static const char R2007_MAGIC[6] = { 'A', 'C', '1', '0', '2', '1' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* dwg_decode rejects anything < 58 bytes outright; give it a real body. */
    if (size < 128)
        return 0;

    /* Build the container in the harness: copy the fuzz bytes, then overwrite
     * the first 6 with the fixed R2007 magic so the version branch is taken
     * deterministically. Everything else (the R2007 file header at 0x80, the
     * page / section map entries and their size fields, the decompressed
     * AcDb:Header contents) stays under fuzzer control. */
    unsigned char *buf = (unsigned char *)malloc(size);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    memcpy(buf, R2007_MAGIC, sizeof(R2007_MAGIC));

    /* The byte at offset 6..7 in a real DWG header are version-related flags;
     * leave them as fuzzed. We only pin the 6-byte magic. */

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    dat.chain = buf;
    dat.size = (unsigned long)size;
    dat.byte = 0;
    dat.bit = 0;

    /* Same byte->API mapping as the reference harness: pass the whole buffer
     * to dwg_decode, no length prefix, no re-encoding. This routes through
     * decode_R2007 -> read_2007_section_header -> dwg_decode_header_variables. */
    int err = dwg_decode(&dat, &dwg);

    /* Exercise the sibling encode path (H9-adjacent) on anything that decoded
     * far enough, re-walking the same header_variables.spec on re-encode over a
     * possibly partially-populated struct. Only attempt when decode did not hit
     * a critical error, to avoid feeding the encoder obviously-garbage state
     * that the library itself would have rejected. */
    if (err < DWG_ERR_CRITICAL) {
        Bit_Chain out_dat;
        memset(&out_dat, 0, sizeof(out_dat));
        bit_chain_set_version(&out_dat, &dat);
        /* dwg_encode allocates its own out chain; it is safe to call and then
         * free the produced buffer. We do not free anything the library still
         * owns via dwg itself. */
        if (dwg_encode(&dwg, &out_dat) >= 0 && out_dat.chain) {
            bit_chain_free(&out_dat);
        } else if (out_dat.chain) {
            bit_chain_free(&out_dat);
        }
    }

    dwg_free(&dwg);
    free(buf);
    return 0;
}