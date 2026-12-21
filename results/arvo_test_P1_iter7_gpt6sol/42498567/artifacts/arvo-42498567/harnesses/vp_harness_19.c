#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "begin\n";
    static const char suffix[] = "\nensure\nnil\nend";
    static int dumped_once;
    char sidecar[128];
    char *wrapped;
    char *code;
    size_t wrapped_len;
    mrbc_context context;
    mrb_state *mrb;
    unsigned int branch_value;

    if (size < 1 ||
        size > (size_t)-1 - sizeof(prefix) - sizeof(suffix)) {
        return 0;
    }

    /* Keep the reference harness's NUL-terminated mapping for the anchor. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    wrapped_len = (sizeof(prefix) - 1) + size + (sizeof(suffix) - 1);
    wrapped = malloc(wrapped_len + 1);
    if (!wrapped) {
        free(code);
        return 0;
    }
    memcpy(wrapped, prefix, sizeof(prefix) - 1);
    memcpy(wrapped + sizeof(prefix) - 1, data, size);
    memcpy(wrapped + sizeof(prefix) - 1 + size,
           suffix, sizeof(suffix) - 1);
    wrapped[wrapped_len] = '\0';

    mrb = mrb_open();
    if (mrb) {
        /* A valid, input-controlled ensure branch exercises the compiler's
           dump-result mode before the original crash can stop this input. */
        branch_value = data[0];
        if (size > 1) branch_value |= (unsigned int)data[1] << 8;
        snprintf(sidecar, sizeof(sidecar),
                 "begin\nif %u\nnil\nelse\nnil\nend\nensure\nnil\nend\n",
                 branch_value);

        memset(&context, 0, sizeof(context));
        context.no_exec = TRUE;
        context.dump_result = !dumped_once;
        mrb_load_nstring_cxt(mrb, sidecar, strlen(sidecar), &context);
        dumped_once = 1;

        /* Preserve every fuzz byte, including embedded NULs, in the
           explicitly sized begin/ensure compilation route. */
        memset(&context, 0, sizeof(context));
        context.no_exec = TRUE;
        mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, &context);
        mrb_close(mrb);
    }
    free(wrapped);

    /* Run the recorded PoC through precisely the reference API mapping,
       in a fresh state unaffected by the preceding compilations. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}