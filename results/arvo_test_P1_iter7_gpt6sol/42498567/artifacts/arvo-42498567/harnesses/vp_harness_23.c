#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "while false\n";
    static const char suffix[] = "\nend";
    const size_t overhead = sizeof(prefix) - 1 + sizeof(suffix) - 1;
    mrb_state *mrb;
    mrbc_context c;
    mrb_value source;
    mrb_sym source_sym;
    mrb_int source_len;
    const char *source_bytes;
    char *code, *loop;
    size_t loop_len;

    if (size < 1 || size > SIZE_MAX - overhead ||
        size == SIZE_MAX) {
        return 0;
    }

    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    loop_len = size + overhead;
    loop = malloc(loop_len);
    if (!loop) {
        free(code);
        return 0;
    }
    memcpy(loop, prefix, sizeof(prefix) - 1);
    memcpy(loop + sizeof(prefix) - 1, data, size);
    memcpy(loop + sizeof(prefix) - 1 + size, suffix, sizeof(suffix) - 1);

    mrb = mrb_open();
    if (!mrb) {
        free(loop);
        free(code);
        return 0;
    }

    /* Intern the complete, explicit-length source and compile the bytes
       returned by that separate public API route. */
    source = mrb_str_new(mrb, loop, loop_len);
    source_sym = mrb_intern_str(mrb, source);
    source_bytes = mrb_sym_name_len(mrb, source_sym, &source_len);
    if (source_bytes && source_len >= 0 &&
        (size_t)source_len == loop_len) {
        memset(&c, 0, sizeof(c));
        c.no_exec = 1;
        mrb_load_nstring_cxt(mrb, source_bytes, loop_len, &c);
    }

    /* Preserve the reference harness's NUL-terminated PoC mapping. */
    mrb->exc = NULL;
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(loop);
    free(code);
    return 0;
}