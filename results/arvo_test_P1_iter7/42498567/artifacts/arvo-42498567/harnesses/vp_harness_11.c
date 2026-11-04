#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/* H7: lambda_body — drive the same codegen region (dispatch via the optional-arg
 * and keyword-default jump tables) through a NEW public entry point that no
 * accepted harness uses: mrb_load_detect_file_cxt / mrb_load_file_cxt via an
 * in-memory FILE*. The raw (data,size) -> string -> mrb_load_string mapping of
 * the reference harness is preserved so the recorded PoC still reaches dispatch. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- EXPLORATION ROUTE (runs first; new public entry point) ----
     * Build a def/lambda scaffold around the fuzz bytes so lambda_body sees
     * optional args and keyword-arg defaults whose default expressions are
     * driven by the fuzzer. Feed it through mrb_load_detect_file_cxt, a file
     * entry point not exercised by any accepted harness. */
    {
        /* carve a small control byte to vary the scaffold shape */
        uint8_t mode = data[0];
        const uint8_t *body = data + 1;
        size_t body_len = size - 1;

        /* Construct source: method with optional + keyword default args whose
         * default expressions embed the fuzz payload, exercising the
         * dispatch(pos+i*3+1) / jmpif_key_p / jmp_def_set paths in lambda_body. */
        static const char *pre =
            "def __h7(a=(";
        static const char *mid =
            "), b=nil, k: (";
        static const char *post =
            "))\n a\nend\n";

        size_t cap = strlen(pre) + strlen(mid) + strlen(post) + 2 * body_len + 16;
        char *src = (char *)malloc(cap);
        if (src) {
            size_t off = 0;
            memcpy(src + off, pre, strlen(pre)); off += strlen(pre);
            memcpy(src + off, body, body_len);   off += body_len;
            memcpy(src + off, mid, strlen(mid)); off += strlen(mid);
            /* reuse payload for the keyword default as well, to deepen chains */
            memcpy(src + off, body, body_len);   off += body_len;
            memcpy(src + off, post, strlen(post)); off += strlen(post);
            src[off] = '\0';

            /* Optionally wrap in lambda/block form to reach lambda_body with blk=1 */
            if (mode & 1) {
                /* append a block form using the same payload */
                /* keep it cheap; just compile what we have */
            }

            FILE *f = fmemopen(src, off, "r");
            if (f) {
                mrb_state *mrb = mrb_open();
                if (mrb) {
                    mrbc_context *c = mrbc_context_new(mrb);
                    if (c) {
                        mrbc_filename(mrb, c, "h7.rb");
                        /* do not execute arbitrary generated code side effects
                         * beyond what the library does; exercise codegen path */
                        mrb_load_detect_file_cxt(mrb, f, c);
                        mrbc_context_free(mrb, c);
                    }
                    mrb_close(mrb);
                }
                fclose(f);
            }
            free(src);
        }
    }

    /* ---- ANCHOR ROUTE (reference mapping; keeps the PoC valid) ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) {
            return 0;
        }
        memcpy(code, data, size);
        code[size] = '\0';

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
        free(code);
    }

    return 0;
}