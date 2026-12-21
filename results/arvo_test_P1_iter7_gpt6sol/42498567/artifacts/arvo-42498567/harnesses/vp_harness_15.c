#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "def f(k: (begin\nx = 0\n";
    static const char suffix[] = "\nend)); nil; end";
    static const char *const fragments[] = {
        "x = 0\n",
        "x = (x || 1)\n",
        "if x; x = 1; else; x = 2; end\n",
        "begin; x = 1; ensure; x = 2; end\n",
        "x &&= 1\n",
        "while x; x = 0; end\n",
        "x = x + 1\n",
        "x = 3\n"
    };
    const size_t groups = size / 16 + (size % 16 != 0);
    const size_t fixed = sizeof(prefix) + sizeof(suffix);
    char *code, *wrapper, *p;
    mrb_state *mrb;
    mrbc_context *ctx;
    size_t i, wrapper_len;

    if (size == 0 || size == (size_t)-1 ||
        groups > ((size_t)-1 - fixed) / 64) {
        return 0;
    }

    /* Preserve the reference target's NUL-terminated PoC mapping. */
    code = malloc(size + 1);
    wrapper = malloc(fixed + groups * 64);
    if (!code || !wrapper) {
        free(wrapper);
        free(code);
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    p = wrapper;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;

    /* Each group contributes a full-range byte value and a byte-selected
       control-flow shape to the keyword default's generated instructions. */
    for (i = 0; i < size; i += 16) {
        unsigned v = data[i + (i + 1 < size)];
        const char *fragment = fragments[data[i] & 7];
        size_t fragment_len = strlen(fragment);

        memcpy(p, fragment, fragment_len);
        p += fragment_len;
        memcpy(p, "x = ", 4);
        p += 4;
        if (v >= 100) {
            *p++ = (char)('0' + v / 100);
            v %= 100;
            *p++ = (char)('0' + v / 10);
        } else if (v >= 10) {
            *p++ = (char)('0' + v / 10);
        }
        *p++ = (char)('0' + v % 10);
        *p++ = '\n';
    }

    memcpy(p, suffix, sizeof(suffix) - 1);
    p += sizeof(suffix) - 1;
    wrapper_len = (size_t)(p - wrapper);
    *p = '\0';

    mrb = mrb_open();
    if (mrb) {
        ctx = mrbc_context_new(mrb);
        if (ctx) {
            struct mrb_parser_state *parser;

            ctx->no_exec = 1;
            mrb_load_nstring_cxt(mrb, wrapper, wrapper_len, ctx);

            /* Enter code generation again through an explicitly parsed
               keyword-default method, before replaying the anchored PoC. */
            mrb->exc = NULL;
            parser = mrb_parse_nstring(mrb, wrapper, wrapper_len, ctx);
            if (parser) {
                mrb_load_exec(mrb, parser, ctx);
            }

            mrbc_context_free(mrb, ctx);
        }

        mrb->exc = NULL;
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(wrapper);
    free(code);
    return 0;
}