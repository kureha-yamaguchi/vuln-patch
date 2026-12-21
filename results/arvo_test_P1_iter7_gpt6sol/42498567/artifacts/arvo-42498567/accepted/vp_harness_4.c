#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] = "begin\n";
    static const char suffix[] = "\nensure\nnil\nend";
    static const char initial[] = "v = 0\n";
    static const char plain[] = "v = v + 1\n";
    static const char branched[] = "if v\nv = v + 1\nend\n";

    if (size < 1 || size > SIZE_MAX - sizeof(prefix) - sizeof(suffix)) {
        return 0;
    }

    /* Preserve the reference harness's exact bytes-to-mrb_load_string mapping. */
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    /*
     * First exercise NODE_ENSURE through explicit-length, compile-only calls.
     * The raw wrapper preserves every input byte in the Ruby body. A second,
     * always-valid body lets the first seed exercise ensure codegen even if
     * its raw bytes are not valid inside the wrapper.
     */
    size_t raw_len = (sizeof(prefix) - 1) + size + (sizeof(suffix) - 1);
    char *raw = malloc(raw_len + 1);
    if (!raw) {
        free(code);
        return 0;
    }
    memcpy(raw, prefix, sizeof(prefix) - 1);
    memcpy(raw + sizeof(prefix) - 1, data, size);
    memcpy(raw + sizeof(prefix) - 1 + size, suffix, sizeof(suffix) - 1);
    raw[raw_len] = '\0';

    unsigned count = data[0]; /* Entire byte range, with no safety clamp. */
    unsigned shape = size > 1 ? data[1] : data[0];
    const char *statement = (shape & 1) ? branched : plain;
    size_t statement_len = strlen(statement);
    size_t generated_len = (sizeof(prefix) - 1) + (sizeof(initial) - 1)
                         + (size_t)count * statement_len
                         + (sizeof(suffix) - 1);
    char *generated = malloc(generated_len + 1);
    if (generated) {
        char *p = generated;
        memcpy(p, prefix, sizeof(prefix) - 1);
        p += sizeof(prefix) - 1;
        memcpy(p, initial, sizeof(initial) - 1);
        p += sizeof(initial) - 1;
        for (unsigned i = 0; i < count; ++i) {
            memcpy(p, statement, statement_len);
            p += statement_len;
        }
        memcpy(p, suffix, sizeof(suffix) - 1);
        generated[generated_len] = '\0';
    }

    mrb_state *probe = mrb_open();
    if (probe) {
        mrbc_context *cxt = mrbc_context_new(probe);
        if (cxt) {
            cxt->no_exec = 1;
            if (generated) {
                struct mrb_parser_state *parser =
                    mrb_parse_nstring(probe, generated, generated_len, cxt);
                mrb_load_exec(probe, parser, cxt);
            }
            mrb_load_nstring_cxt(probe, raw, raw_len, cxt);
            mrbc_context_free(probe, cxt);
        }
        mrb_close(probe);
    }

    free(generated);
    free(raw);

    /* Use a fresh state so earlier parsing cannot change the PoC's route. */
    mrb_state *mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}