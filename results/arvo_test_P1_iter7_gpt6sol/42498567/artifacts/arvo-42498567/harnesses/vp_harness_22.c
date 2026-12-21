#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "while false\n";
    static const char suffix[] = "\nend";
    static const char statement[] = "foo\n";
    size_t count, generated_len, wrapped_len, i, pos;
    char *code, *generated, *wrapped;
    mrb_state *mrb;
    mrbc_context *c;

    if (size < 2 ||
        size > (size_t)-1 - (sizeof(prefix) + sizeof(suffix) - 1))
        return 0;

    count = ((size_t)data[0] << 8) | data[1];
    generated_len = sizeof(prefix) - 1 +
                    count * (sizeof(statement) - 1) +
                    sizeof(suffix) - 1;
    wrapped_len = sizeof(prefix) - 1 + size + sizeof(suffix) - 1;

    code = malloc(size + 1);
    generated = malloc(generated_len + 1);
    wrapped = malloc(wrapped_len + 1);
    if (!code || !generated || !wrapped) {
        free(code);
        free(generated);
        free(wrapped);
        return 0;
    }

    memcpy(code, data, size);
    code[size] = '\0';

    pos = 0;
    memcpy(generated + pos, prefix, sizeof(prefix) - 1);
    pos += sizeof(prefix) - 1;
    for (i = 0; i < count; ++i) {
        memcpy(generated + pos, statement, sizeof(statement) - 1);
        pos += sizeof(statement) - 1;
    }
    memcpy(generated + pos, suffix, sizeof(suffix) - 1);
    generated[generated_len] = '\0';

    memcpy(wrapped, prefix, sizeof(prefix) - 1);
    memcpy(wrapped + sizeof(prefix) - 1, data, size);
    memcpy(wrapped + sizeof(prefix) - 1 + size,
           suffix, sizeof(suffix) - 1);
    wrapped[wrapped_len] = '\0';

    mrb = mrb_open();
    if (mrb) {
        c = mrbc_context_new(mrb);
        if (c) {
            c->no_exec = 1;

            /* Enter code generation through the parser API directly. */
            mrb_load_exec(
                mrb, mrb_parse_nstring(mrb, generated, generated_len, c), c);
            mrb->exc = NULL;

            /* Also compile the unmodified fuzz bytes as a loop body. */
            mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, c);
            mrb->exc = NULL;

            mrbc_context_free(mrb, c);
        }

        /* Preserve the recorded PoC's original bytes-to-API mapping. */
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(wrapped);
    free(generated);
    free(code);
    return 0;
}