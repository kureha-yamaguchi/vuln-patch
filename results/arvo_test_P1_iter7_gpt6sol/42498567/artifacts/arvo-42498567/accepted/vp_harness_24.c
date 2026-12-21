#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "while false\n";
    static const char suffix[] = "\nend";
    const size_t overhead = sizeof(prefix) - 1 + 2 + sizeof(suffix) - 1;
    char *code, *loop, *p;
    char literal[] = "\"a\"";
    mrb_state *mrb;
    mrbc_context c = {0};
    mrb_value name;

    if (size < 1 || size > (size_t)-1 - overhead - 1) return 0;

    code = malloc(size + 1);
    loop = malloc(size + overhead + 1);
    if (!code || !loop) {
        free(code);
        free(loop);
        return 0;
    }

    /* Preserve the reference harness's mapping for the recorded PoC. */
    memcpy(code, data, size);
    code[size] = '\0';

    /*
     * Use a valid, input-selected identifier both for symbol interning and
     * inside the compiled loop. Never pass arbitrary source bytes to the
     * symbol API.
     */
    literal[1] = (char)('a' + data[0] % 26);
    p = loop;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;
    *p++ = literal[1];
    *p++ = '\n';
    memcpy(p, data, size);
    p += size;
    memcpy(p, suffix, sizeof(suffix) - 1);
    p += sizeof(suffix) - 1;
    *p = '\0';

    mrb = mrb_open();
    if (mrb) {
        name = mrb_load_string(mrb, literal);
        if (!mrb->exc) {
            (void)mrb_intern_str(mrb, name);
        }

        /* Compile, but do not execute, the source-controlled loop body. */
        mrb->exc = NULL;
        c.no_exec = 1;
        (void)mrb_load_nstring_cxt(mrb, loop, size + overhead, &c);

        /* Keep the original NUL-terminated PoC route as the final anchor. */
        mrb->exc = NULL;
        (void)mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(loop);
    free(code);
    return 0;
}