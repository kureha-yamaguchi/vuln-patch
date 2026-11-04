#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* mrb_load_file_cxt is a public API declared in mruby/compile.h.
   No accepted harness calls it. It reaches mrb_load_exec -> mrb_top_run ->
   mrb_vm_run -> ... -> obj_hash_code -> mrb_str_hash -> mrb_byte_hash_step,
   the same region as the recorded PoC, but through the FILE-based loader
   entry point rather than mrb_load_string. That is a distinct public route
   into the hash-rebuild / String-key fast path (H4). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Keep the reference harness's byte-to-API mapping: the whole (data, size)
       buffer is the Ruby source, NUL-terminated, no prefix consumed, no
       re-encoding. We just hand it to the library through a FILE* instead of
       a C string, so the exact PoC bytes still become the exact script. */
    char *code = (char *)malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(code);
        return 0;
    }

    /* In-memory FILE so we stay fast and avoid temp files. fmemopen is POSIX
       and available in the OSS-Fuzz build environment. */
    FILE *f = fmemopen(code, size, "r");
    if (f) {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            /* Drive the PoC bytes into the hash region through the
               file-based loader entry point. This exercises the same
               mrb_load_exec -> mrb_top_run -> VM -> hash path from a public
               API no accepted harness uses. */
            mrb_load_file_cxt(mrb, f, c);
            mrbc_context_free(mrb, c);
        }
        fclose(f);
    }

    mrb_close(mrb);
    free(code);
    return 0;
}