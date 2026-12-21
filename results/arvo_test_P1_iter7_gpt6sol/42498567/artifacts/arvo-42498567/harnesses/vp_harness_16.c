#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stdio.h>

/* OSS-Fuzz runs on Linux; declare this even when feature-test macros hide it. */
extern FILE *fmemopen(void *buf, size_t size, const char *mode);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "def f(k: (begin\n";
    static const char suffix[] = "\nend)); nil; end\n";
    static const char hex[] = "0123456789abcdef";
    const size_t overhead = sizeof(prefix) + sizeof(suffix) - 1;
    size_t count, structured_len, raw_len, i, pos;
    char *structured, *raw, *code;
    mrb_state *mrb;
    mrbc_context *ctx;
    FILE *stream;

    if (size < 1 || size > SIZE_MAX - overhead) return 0;

    count = size / 4 + (size % 4 != 0);
    if (count > (SIZE_MAX - overhead - sizeof("x=0\n")) / 8) return 0;

    structured_len = (sizeof(prefix) - 1) + sizeof("x=0\n") - 1
                   + count * 8 + sizeof(suffix) - 1;
    raw_len = (sizeof(prefix) - 1) + size + sizeof(suffix) - 1;

    structured = malloc(structured_len + 1);
    raw = malloc(raw_len + 1);
    code = malloc(size + 1);
    if (!structured || !raw || !code) {
        free(structured);
        free(raw);
        free(code);
        return 0;
    }

    pos = 0;
    memcpy(structured + pos, prefix, sizeof(prefix) - 1);
    pos += sizeof(prefix) - 1;
    memcpy(structured + pos, "x=0\n", sizeof("x=0\n") - 1);
    pos += sizeof("x=0\n") - 1;

    /* Every sampled byte controls a full-range Ruby integer operand.
       Input length controls how far the keyword-default jump must span. */
    for (i = 0; i < size; i += 4) {
        structured[pos++] = 'x';
        structured[pos++] = '+';
        structured[pos++] = '=';
        structured[pos++] = '0';
        structured[pos++] = 'x';
        structured[pos++] = hex[data[i] >> 4];
        structured[pos++] = hex[data[i] & 15];
        structured[pos++] = '\n';
    }
    memcpy(structured + pos, suffix, sizeof(suffix) - 1);
    structured[structured_len] = '\0';

    memcpy(raw, prefix, sizeof(prefix) - 1);
    memcpy(raw + sizeof(prefix) - 1, data, size);
    memcpy(raw + sizeof(prefix) - 1 + size, suffix, sizeof(suffix) - 1);
    raw[raw_len] = '\0';

    /* Preserve the reference target's exact bytes-to-string mapping. */
    memcpy(code, data, size);
    code[size] = '\0';

    mrb = mrb_open();
    if (mrb) {
        ctx = mrbc_context_new(mrb);
        if (ctx) {
            ctx->no_exec = TRUE;

            /* A distinct public loader route reaches keyword-default
               code generation with a syntactically valid, length-controlled
               body before the recorded PoC is replayed. */
            stream = fmemopen(structured, structured_len, "r");
            if (stream) {
                mrb_load_detect_file_cxt(mrb, stream, ctx);
                fclose(stream);
                mrb->exc = NULL;
            }

            /* Also test the unmodified fuzz bytes inside the assigned
               keyword-default scaffold, including embedded NULs. */
            mrb_load_nstring_cxt(mrb, raw, raw_len, ctx);
            mrb->exc = NULL;
            mrbc_context_free(mrb, ctx);
        }

        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(code);
    free(raw);
    free(structured);
    return 0;
}