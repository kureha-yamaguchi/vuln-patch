#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char head[] = "while false\n";
    static const char tail[] = "\nend";
    const size_t hlen = sizeof(head) - 1;
    const size_t tlen = sizeof(tail) - 1;
    size_t single_len, nested_len;
    char *code, *single, *nested;
    mrb_state *mrb;
    mrbc_context *c;

    if (size < 1 || size > SIZE_MAX - 2 * hlen - 2 * tlen - 1)
        return 0;

    single_len = hlen + size + tlen;
    nested_len = 2 * hlen + size + 2 * tlen;

    code = malloc(size + 1);
    single = malloc(single_len + 1);
    nested = malloc(nested_len + 1);
    if (!code || !single || !nested) {
        free(nested);
        free(single);
        free(code);
        return 0;
    }

    /* Preserve the reference harness's exact bytes-to-string mapping. */
    memcpy(code, data, size);
    code[size] = '\0';

    memcpy(single, head, hlen);
    memcpy(single + hlen, data, size);
    memcpy(single + hlen + size, tail, tlen);
    single[single_len] = '\0';

    memcpy(nested, head, hlen);
    memcpy(nested + hlen, head, hlen);
    memcpy(nested + 2 * hlen, data, size);
    memcpy(nested + 2 * hlen + size, tail, tlen);
    memcpy(nested + 2 * hlen + size + tlen, tail, tlen);
    nested[nested_len] = '\0';

    mrb = mrb_open();
    if (mrb) {
        c = mrbc_context_new(mrb);
        if (c) {
            c->no_exec = TRUE;

            /* Compile the fuzzed body behind a loop-exit jump. */
            mrb_load_nstring_cxt(mrb, single, single_len, c);

            /* Exercise a separate, nested loop patch graph via direct parsing. */
            mrb->exc = NULL;
            mrb_load_exec(mrb,
                          mrb_parse_nstring(mrb, nested, nested_len, c),
                          c);

            mrbc_context_free(mrb, c);
        }

        /* Keep the recorded PoC's original load path and unmodified bytes. */
        mrb->exc = NULL;
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(nested);
    free(single);
    free(code);
    return 0;
}