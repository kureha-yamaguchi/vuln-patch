#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H3 route variant: ht_set_without_ib_adjustment reached through the
 * FILE-based loader entry point (mrb_load_file_cxt / mrb_load_detect_file_cxt),
 * which no accepted harness uses. The recorded PoC bytes are fed verbatim
 * (no prefix consumed, no re-encoding) into an in-memory FILE*, so the same
 * Ruby source drives mrb_load_exec -> VM -> Hash rebuild -> obj_hash_code ->
 * mrb_str_hash -> mrb_byte_hash_step, but along the file-loading call chain
 * (mrb_load_file_cxt) instead of mrb_load_string.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    mrbc_context *cxt = mrbc_context_new(mrb);
    if (!cxt) {
        mrb_close(mrb);
        return 0;
    }

    /*
     * Feed the exact PoC bytes to the API the same way the reference harness
     * does: NUL-terminated copy, no length prefix, no byte translation.
     * Here the payload is wrapped in an in-memory FILE* so the file-based
     * loader (mrb_load_detect_file_cxt -> mrb_load_file_cxt -> mrb_load_exec)
     * is exercised as the new route into the hash region.
     */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        mrbc_context_free(mrb, cxt);
        mrb_close(mrb);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    FILE *f = fmemopen(code, size, "rb");
    if (f) {
        /* New public entry point: file loader, detects format then parses/runs. */
        mrb_load_detect_file_cxt(mrb, f, cxt);
        fclose(f);
    } else {
        /* Fallback so the PoC still reaches the region if fmemopen is absent. */
        mrb_load_nstring_cxt(mrb, code, size, cxt);
    }

    mrbc_context_free(mrb, cxt);
    mrb_close(mrb);
    free(code);
    return 0;
}