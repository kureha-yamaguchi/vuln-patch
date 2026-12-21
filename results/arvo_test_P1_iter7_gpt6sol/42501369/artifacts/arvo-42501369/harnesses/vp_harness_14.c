#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "f = Fiber.new do\n";
    static const char suffix[] = "\nend\nf.resume\n";
    static const char hex[] = "0123456789abcdef";
    char fiber_source[8192];
    char *code, *wrapped, *p;
    size_t n, i, wrapped_len;
    mrb_state *mrb;

    if (size < 1 ||
        size > SIZE_MAX - sizeof(prefix) - sizeof(suffix)) {
        return 0;
    }

    code = malloc(size + 1);
    wrapped_len = (sizeof(prefix) - 1) + size + (sizeof(suffix) - 1);
    wrapped = malloc(wrapped_len + 1);
    if (!code || !wrapped) {
        free(code);
        free(wrapped);
        return 0;
    }

    /* Preserve the reference target's exact bytes-to-string mapping. */
    memcpy(code, data, size);
    code[size] = '\0';

    memcpy(wrapped, prefix, sizeof(prefix) - 1);
    memcpy(wrapped + sizeof(prefix) - 1, data, size);
    memcpy(wrapped + sizeof(prefix) - 1 + size,
           suffix, sizeof(suffix) - 1);
    wrapped[wrapped_len] = '\0';

    mrb = mrb_open();
    if (!mrb) {
        free(wrapped);
        free(code);
        return 0;
    }

    /*
     * Give the seed a valid fiber execution path even when its unmodified
     * bytes are not valid Ruby inside a block. The first byte selects the
     * full 0..255 range of symbol counts; subsequent bytes supply symbol
     * contents. Distinct suffixes produce distinct symbol references.
     */
    n = size - 1;
    if (n > data[0]) n = data[0];

    p = fiber_source;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;

    for (i = 0; i < n; ++i) {
        memcpy(p, "v = :\"\\x", 8);
        p += 8;
        *p++ = hex[data[i + 1] >> 4];
        *p++ = hex[data[i + 1] & 15];
        *p++ = hex[(i >> 4) & 15];
        *p++ = hex[i & 15];
        *p++ = '"';
        *p++ = '\n';
    }

    memcpy(p, "v = :\"", 6);
    p += 6;
    for (i = 0; i < n; ++i) {
        *p++ = '\\';
        *p++ = 'x';
        *p++ = hex[data[i + 1] >> 4];
        *p++ = hex[data[i + 1] & 15];
    }
    *p++ = '"';
    *p++ = '\n';
    memcpy(p, suffix + 1, sizeof(suffix) - 2);
    p += sizeof(suffix) - 2;

    mrb_load_exec(mrb,
                  mrb_parse_nstring(mrb, fiber_source,
                                    (size_t)(p - fiber_source), NULL),
                  NULL);

    /* Also try the entire, unmodified input as the fiber's Ruby body. */
    mrb->exc = NULL;
    mrb_load_exec(mrb,
                  mrb_parse_nstring(mrb, wrapped, wrapped_len, NULL),
                  NULL);

    /* The recorded PoC retains its original reference-harness entry path. */
    mrb->exc = NULL;
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(wrapped);
    free(code);
    return 0;
}