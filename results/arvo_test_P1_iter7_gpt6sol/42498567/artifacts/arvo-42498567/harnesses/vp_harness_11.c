#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static mrb_state *mrb;
    static const char prefix[] = "obj = nil; obj&.m(begin\n";
    static const char suffix[] = "\nend)";
    static const char generated_prefix[] =
        "obj = nil; obj&.m(begin\nx = 0\n";
    static const char generated_suffix[] = "x\nend)";
    static const char *const statements[] = {
        "x = x + 1\n",
        "x = x || 1\n",
        "x = x && 1\n",
        "x = x ? 1 : 0\n"
    };
    char *code, *wrapped, *generated, *out;
    size_t wrapped_len, generated_len, i;
    unsigned repetitions;
    mrbc_context context;
    FILE *file;
    int arena;

    if (size == 0 ||
        size > (size_t)-1 - sizeof(prefix) - sizeof(suffix)) {
        return 0;
    }

    code = malloc(size + 1);
    wrapped_len = sizeof(prefix) - 1 + size + sizeof(suffix) - 1;
    wrapped = malloc(wrapped_len + 1);
    if (!code || !wrapped) {
        free(code);
        free(wrapped);
        return 0;
    }

    /* Preserve the reference target's exact bytes-to-C-string mapping. */
    memcpy(code, data, size);
    code[size] = '\0';

    memcpy(wrapped, prefix, sizeof(prefix) - 1);
    memcpy(wrapped + sizeof(prefix) - 1, data, size);
    memcpy(wrapped + sizeof(prefix) - 1 + size,
           suffix, sizeof(suffix) - 1);
    wrapped[wrapped_len] = '\0';

    /* The full 16-bit field controls how much code lies before JMPNIL's
       operand is patched. Other bytes select the emitted expressions. */
    repetitions = data[0];
    if (size > 1) repetitions |= (unsigned)data[1] << 8;
    generated = malloc((size_t)repetitions * 16 +
                       sizeof(generated_prefix) +
                       sizeof(generated_suffix));
    if (!generated) {
        free(wrapped);
        free(code);
        return 0;
    }

    out = generated;
    memcpy(out, generated_prefix, sizeof(generated_prefix) - 1);
    out += sizeof(generated_prefix) - 1;
    for (i = 0; i < repetitions; ++i) {
        uint8_t choice = size > 2 ? data[2 + i % (size - 2)] : data[0];
        const char *statement = statements[choice & 3];
        size_t len = strlen(statement);
        memcpy(out, statement, len);
        out += len;
    }
    memcpy(out, generated_suffix, sizeof(generated_suffix) - 1);
    out += sizeof(generated_suffix) - 1;
    *out = '\0';
    generated_len = (size_t)(out - generated);

    if (!mrb) mrb = mrb_open();
    if (!mrb) {
        free(generated);
        free(wrapped);
        free(code);
        return 0;
    }

    arena = mrb_gc_arena_save(mrb);
    memset(&context, 0, sizeof(context));
    context.no_exec = TRUE;

    /* Enter the compiler through the file loader before the anchored call.
       If a temporary stream is unavailable, use the split parser/loader
       route on the same generated safe-navigation source. */
    file = tmpfile();
    if (file && fwrite(generated, 1, generated_len, file) == generated_len) {
        rewind(file);
        mrb_load_file_cxt(mrb, file, &context);
    }
    else {
        struct mrb_parser_state *parser =
            mrb_parse_nstring(mrb, generated, generated_len, &context);
        mrb_load_exec(mrb, parser, &context);
    }
    if (file) fclose(file);
    mrb->exc = NULL;

    /* Keep the fuzz bytes unmodified inside the assigned H1 scaffold. */
    mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, &context);
    mrb->exc = NULL;

    /* Anchor: identical C-string construction and API as the reference. */
    mrb_load_string(mrb, code);
    mrb->exc = NULL;
    mrb_gc_arena_restore(mrb, arena);

    free(generated);
    free(wrapped);
    free(code);
    return 0;
}