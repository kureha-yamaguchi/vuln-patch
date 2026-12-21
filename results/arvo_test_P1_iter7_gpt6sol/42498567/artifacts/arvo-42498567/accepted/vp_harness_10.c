#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

static char *
make_branch_source(unsigned before, unsigned inside, size_t *length)
{
    static const char head[] = "if $f\n";
    static const char pad[] = "$p=0\n";
    static const char tail[] = "end\n";
    const size_t block = sizeof(head) - 1 + sizeof(tail) - 1;
    size_t cap = 2 * block + ((size_t)before + inside) * (sizeof(pad) - 1);
    char *source = malloc(cap + 1);
    char *out;

    if (!source) return NULL;
    out = source;

#define APPEND_LITERAL(s) do {                 \
    memcpy(out, (s), sizeof(s) - 1);           \
    out += sizeof(s) - 1;                      \
} while (0)

    APPEND_LITERAL(head);
    while (before--) APPEND_LITERAL(pad);
    APPEND_LITERAL(tail);

    APPEND_LITERAL(head);
    while (inside--) APPEND_LITERAL(pad);
    APPEND_LITERAL(tail);

#undef APPEND_LITERAL

    *out = '\0';
    *length = (size_t)(out - source);
    return source;
}

static void
run_constructed_proc(mrb_state *mrb, unsigned before, unsigned inside)
{
    size_t length;
    char *source = make_branch_source(before, inside, &length);
    struct mrb_parser_state *parser;

    if (!source) return;

    parser = mrb_parse_nstring(mrb, source, length, NULL);
    if (parser) {
        if (parser->tree && !parser->nerr) {
            struct RProc *proc = mrb_generate_code(mrb, parser);
            mrb_parser_free(parser);
            if (proc) mrb_load_proc(mrb, proc);
        }
        else {
            mrb_parser_free(parser);
        }
    }

    free(source);
    mrb->exc = NULL;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    char *code;
    mrb_state *mrb;

    if (size < 4 || size == (size_t)-1) return 0;

    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* Execute a proc before the anchor, without entering the RITE loader. */
    run_constructed_proc(mrb, data[0], data[1]);

    /* Exercise full-width padding and branch-length fields on selected inputs. */
    if (size >= 9 && (data[4] & 31) == 0) {
        unsigned before = (unsigned)data[5] | ((unsigned)data[6] << 8);
        unsigned inside = (unsigned)data[7] | ((unsigned)data[8] << 8);
        run_constructed_proc(mrb, before, inside);
    }

    /* Preserve the reference harness's exact bytes-to-source mapping. */
    mrb_load_string(mrb, code);

    mrb_close(mrb);
    free(code);
    return 0;
}