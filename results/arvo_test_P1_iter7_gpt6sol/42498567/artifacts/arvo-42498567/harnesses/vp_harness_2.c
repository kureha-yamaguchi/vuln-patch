#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "def f(k: (begin\n";
    static const char suffix[] = "\nend)); nil; end";
    static const char init[] = "x=0;";
    static const char short_step[] = "x=1;";
    static const char long_step[] = "x=x+1;";
    const char *step;
    size_t step_len, count, i, used;
    char *code, *raw, *generated;
    mrb_state *mrb;
    mrbc_context *ctx;

    if (size < 1 || size > 262144) return 0;

    /* Preserve the reference harness's exact bytes-to-string mapping. */
    code = malloc(size + 1);
    raw = malloc((sizeof(prefix) - 1) + size + (sizeof(suffix) - 1) + 1);
    if (!code || !raw) {
        free(code);
        free(raw);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    used = 0;
    memcpy(raw + used, prefix, sizeof(prefix) - 1);
    used += sizeof(prefix) - 1;
    memcpy(raw + used, data, size);
    used += size;
    memcpy(raw + used, suffix, sizeof(suffix) - 1);
    used += sizeof(suffix) - 1;
    raw[used] = '\0';

    /* The full 16-bit field controls bytecode growth before keyword-default
       jump positions are patched. A generated body stays valid Ruby even
       when the raw PoC bytes are not valid inside a default expression. */
    count = data[0];
    if (size > 1) count |= (size_t)data[1] << 8;
    step = (size > 2 && (data[2] & 1)) ? long_step : short_step;
    step_len = strlen(step);

    generated = malloc((sizeof(prefix) - 1) + (sizeof(init) - 1) +
                       count * step_len + (sizeof(suffix) - 1) + 1);
    if (!generated) {
        free(raw);
        free(code);
        return 0;
    }
    used = 0;
    memcpy(generated + used, prefix, sizeof(prefix) - 1);
    used += sizeof(prefix) - 1;
    memcpy(generated + used, init, sizeof(init) - 1);
    used += sizeof(init) - 1;
    for (i = 0; i < count; ++i) {
        memcpy(generated + used, step, step_len);
        used += step_len;
    }
    memcpy(generated + used, suffix, sizeof(suffix) - 1);
    used += sizeof(suffix) - 1;
    generated[used] = '\0';

    mrb = mrb_open();
    if (mrb) {
        ctx = mrbc_context_new(mrb);

        /* Exercise the keyword-default patch site through a distinct public
           entry point before the anchored call can reproduce its crash. */
        mrb_load_nstring(mrb, generated, used);
        mrb->exc = NULL;

        if (ctx) {
            ctx->no_exec = 1;
            mrb_load_nstring_cxt(
                mrb, raw,
                (sizeof(prefix) - 1) + size + (sizeof(suffix) - 1),
                ctx);
            mrb->exc = NULL;
        }

        mrb_load_string(mrb, code);

        if (ctx) mrbc_context_free(mrb, ctx);
        mrb_close(mrb);
    }

    free(generated);
    free(raw);
    free(code);
    return 0;
}