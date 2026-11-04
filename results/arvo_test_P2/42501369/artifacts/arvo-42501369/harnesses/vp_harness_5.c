#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * Route: feed the same bytes through the FILE-based loader
 * (mrb_load_file_cxt -> mrb_parse_file -> mrb_load_exec -> mrb_top_run ->
 * mrb_vm_run -> mrb_vm_exec) with an explicit compile context. Then run the
 * reference string-based anchor on a fresh state.
 *
 * The file route reads the whole buffer, embedded NULs included, while the
 * string route stops at strlen(). That lets the fuzzer vary the program text
 * seen by the VM's break/return unwinding code.
 */
static void run_file_route(const uint8_t *data, size_t size) {
    FILE *f = tmpfile();
    if (!f) return;
    if (fwrite(data, 1, size, f) != size) {
        fclose(f);
        return;
    }
    rewind(f);

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        fclose(f);
        return;
    }
    mrbc_context *cxt = mrbc_context_new(mrb);
    if (cxt) {
        mrbc_filename(mrb, cxt, "fuzz.rb");
        mrb_load_file_cxt(mrb, f, cxt);
        /* Re-entrant use: run again with the same context (keep_lv now set),
           so the second run goes through stack_keep > 0 in mrb_vm_run. */
        rewind(f);
        mrb->exc = NULL;
        mrb_load_file_cxt(mrb, f, cxt);
        mrbc_context_free(mrb, cxt);
    }
    mrb_close(mrb);
    fclose(f);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* New route first: file-based loader with a compile context. */
    run_file_route(data, size);

    /* Anchor: same bytes-to-API mapping as the reference harness. */
    char *code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';
    mrb_state *mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}