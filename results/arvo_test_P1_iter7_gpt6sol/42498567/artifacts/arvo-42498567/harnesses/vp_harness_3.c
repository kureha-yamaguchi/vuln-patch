#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "begin\n";
    static const char suffix[] = "\nensure\nnil\nend";
    static const char assignment[] = "a=1\n";
    static const char branch[] = "if a\n a=1\nend\n";

    char *code, *wrapped, *generated, *p;
    size_t wrapped_len, generated_cap, i;
    unsigned count;
    mrb_state *mrb;
    mrbc_context *c;

    if (size < 1 ||
        size > (size_t)-1 - sizeof(prefix) - sizeof(suffix)) {
        return 0;
    }

    /* Preserve the reference harness's exact bytes-to-string mapping. */
    code = malloc(size + 1);
    wrapped_len = (sizeof(prefix) - 1) + size + (sizeof(suffix) - 1);
    wrapped = malloc(wrapped_len + 1);
    if (!code || !wrapped) {
        free(code);
        free(wrapped);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    memcpy(wrapped, prefix, sizeof(prefix) - 1);
    memcpy(wrapped + sizeof(prefix) - 1, data, size);
    memcpy(wrapped + sizeof(prefix) - 1 + size,
           suffix, sizeof(suffix));

    /*
     * The first two bytes control the full, unclamped range of body lengths.
     * Subsequent bytes select statements, so even an initially malformed
     * source seed also produces a syntactically valid ensure body.
     */
    count = data[0];
    if (size > 1) count |= (unsigned)data[1] << 8;
    generated_cap = (sizeof(prefix) - 1) +
                    (size_t)count * (sizeof(branch) - 1) +
                    (sizeof(suffix) - 1) + 1;
    generated = malloc(generated_cap);
    if (!generated) {
        free(wrapped);
        free(code);
        return 0;
    }

    p = generated;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;
    for (i = 0; i < count; i++) {
        const char *stmt;
        size_t len;
        uint8_t selector = data[size > 2 ? 2 + i % (size - 2) : 0];

        if (selector & 2) {
            stmt = branch;
            len = sizeof(branch) - 1;
        }
        else {
            stmt = assignment;
            len = sizeof(assignment) - 1;
        }
        memcpy(p, stmt, len);
        p += len;
    }
    memcpy(p, suffix, sizeof(suffix));

    mrb = mrb_open();
    if (mrb) {
        c = mrbc_context_new(mrb);
        if (c) {
            c->no_exec = 1;

            /* Exercise a valid, source-sized ensure through a new API route. */
            mrb_load_string_cxt(mrb, generated, c);
            mrb->exc = NULL;

            /* Exercise the unmodified source bytes, including embedded NULs. */
            mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, c);
            mrb->exc = NULL;
            mrbc_context_free(mrb, c);
        }

        /* Replay the seed through the reference harness's original route. */
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(generated);
    free(wrapped);
    free(code);
    return 0;
}