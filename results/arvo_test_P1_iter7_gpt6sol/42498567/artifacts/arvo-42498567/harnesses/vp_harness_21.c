#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "while false\n";
    static const char suffix[] = "\nend";
    const size_t prefix_len = sizeof(prefix) - 1;
    const size_t suffix_len = sizeof(suffix) - 1;
    char *code;
    char *loop;
    size_t loop_len;
    mrb_state *mrb;
    mrbc_context c = {0};

    if (size < 1 ||
        size > (size_t)-1 - prefix_len - suffix_len - 1) {
        return 0;
    }

    code = malloc(size + 1);
    loop_len = prefix_len + size + suffix_len;
    loop = malloc(loop_len + 1);
    if (!code || !loop) {
        free(code);
        free(loop);
        return 0;
    }

    /* Preserve the reference harness's bytes-to-string mapping for the PoC. */
    memcpy(code, data, size);
    code[size] = '\0';

    memcpy(loop, prefix, prefix_len);
    memcpy(loop + prefix_len, data, size);
    memcpy(loop + prefix_len + size, suffix, suffix_len);
    loop[loop_len] = '\0';

    c.no_exec = 1;
    mrb = mrb_open();
    if (mrb) {
        /* Exercise direct parsing as a distinct entry into loop codegen. */
        mrb_load_exec(mrb, mrb_parse_nstring(mrb, loop, loop_len, &c), &c);

        /* Exercise the explicit-length loader's compile-only path as well. */
        mrb_load_nstring_cxt(mrb, loop, loop_len, &c);
        mrb_close(mrb);
    }

    /* Use a fresh state so a rejected wrapper cannot mask the anchored call. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(loop);
    free(code);
    return 0;
}