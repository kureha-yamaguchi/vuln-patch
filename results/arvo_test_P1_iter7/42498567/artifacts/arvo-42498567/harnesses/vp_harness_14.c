#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* H8: codegen of very large conditional/loop bodies -> dispatch walks a
 * jump-link chain whose offsets approach INT16_MAX. The primary anchor keeps
 * the reference harness's exact byte->API mapping (raw NUL-terminated copy
 * into mrb_load_string). The exploration inflates the body to push the iseq
 * size toward the codegen_error(INT16_MAX) boundary and drives it through a
 * distinct option path (mrbc_context with no_exec) via mrb_load_nstring_cxt. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- ANCHOR: exact reference byte->API mapping (must crash vuln build) ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) return 0;
        memcpy(code, data, size);
        code[size] = '\0';

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
        free(code);
    }

    /* ---- EXPLORATION: H8 large-body variant through a new route/option path ---- */
    /* Carve a repeat count from the last byte and wrap the fuzz body inside a
     * conditional/loop wrapper so the generated iseq grows large (toward
     * INT16_MAX), exercising the chain-walk in dispatch at a large pc. This
     * uses mrb_load_nstring_cxt with a context configured for compile-only
     * (no_exec) + dump, a path the reference harness does not drive. */
    {
        /* Build: "while true\n <body>\n <body>\n ... end\n" with N copies.
         * Cap total size so per-input work stays small/fast. */
        size_t n = (size_t)(data[size - 1]) + 1;   /* 1..256 */
        if (n > 64) n = 64;

        size_t body_len = size;
        /* guard against overflow / runaway allocations */
        if (body_len > 0 && body_len < (1u << 20)) {
            const char *prefix = "while true\n";
            const char *suffix = "\nend\n";
            size_t plen = strlen(prefix);
            size_t slen = strlen(suffix);

            /* each repeated unit: body + newline */
            size_t unit = body_len + 1;
            size_t total = plen + slen + unit * n + 1;

            /* keep the wrapped buffer bounded to stay fast */
            if (total < (4u << 20)) {
                char *buf = (char *)malloc(total);
                if (buf) {
                    size_t off = 0;
                    memcpy(buf + off, prefix, plen); off += plen;
                    for (size_t i = 0; i < n; i++) {
                        memcpy(buf + off, data, body_len); off += body_len;
                        buf[off++] = '\n';
                    }
                    memcpy(buf + off, suffix, slen); off += slen;
                    buf[off] = '\0';

                    mrb_state *mrb = mrb_open();
                    if (mrb) {
                        mrbc_context *c = mrbc_context_new(mrb);
                        if (c) {
                            mrbc_filename(mrb, c, "h8_large_body");
                            c->no_exec = 1;   /* compile-only: isolate codegen */
                            /* length-accurate entry; off == strlen(buf) */
                            mrb_load_nstring_cxt(mrb, buf, off, c);
                            mrbc_context_free(mrb, c);
                        }
                        mrb_close(mrb);
                    }
                    free(buf);
                }
            }
        }
    }

    return 0;
}