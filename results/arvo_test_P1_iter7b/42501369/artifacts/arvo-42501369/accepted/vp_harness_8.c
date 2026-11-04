#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/* POSIX; declared here so no feature-test macro has to precede the
 * verbatim include block above. */
FILE *fmemopen(void *buf, size_t size, const char *mode);

/*
 * H7: pool-indexed OP_LOADL in mrb_vm_exec.
 *
 * Route taken: the fuzz bytes are driven through mrb_load_file_cxt
 * (an in-memory FILE* via fmemopen) rather than the already-covered
 * string entry points.  mrb_load_file_cxt is listed as a region
 * function NOT yet exercised by any accepted harness, and it reaches
 * the same mrb_load_exec -> mrb_top_run -> mrb_vm_run -> mrb_vm_exec
 * path that produces and executes the attacker-shaped irep.
 *
 * To bias codegen toward emitting many OP_LOADL opcodes (large pool
 * indices, the distinct pool[] allocation from syms[]), we prepend a
 * small literal-heavy preamble to the fuzzed source before feeding it
 * to the compiler.  The fuzzer's mutations of the PoC still drive the
 * bulk of the parsed state; the preamble only nudges the literal pool
 * larger so pool-indexed branches are more likely to be exercised.
 *
 * The context is created with no_exec cleared (default) so execution
 * runs through the VM, and keep_lv handling is left to the library.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1) {
        return 0;
    }

    /* literal-heavy preamble to encourage LOADL emission */
    static const char preamble[] =
        "a=1.5;b=2.25;c=3.125;d=4.0625;e=5.03125;"
        "f=\"x\";g=\"y\";h=\"z\";i=1000000;j=2000000;"
        "k=[a,b,c,d,e,f,g,h,i,j];";
    const size_t pre_len = sizeof(preamble) - 1;

    size_t total = pre_len + size;
    char *buf = (char *)malloc(total + 1);
    if (!buf) {
        return 0;
    }
    memcpy(buf, preamble, pre_len);
    memcpy(buf + pre_len, data, size);
    buf[total] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        free(buf);
        return 0;
    }

    /* Drive the bytes through the file-based loader (new route). */
    FILE *f = fmemopen(buf, total, "rb");
    if (f) {
        mrbc_context *c = mrbc_context_new(mrb);
        if (c) {
            /* feed through the uncovered file entry point */
            mrb_load_file_cxt(mrb, f, c);
            mrbc_context_free(mrb, c);
        } else {
            mrb_load_file_cxt(mrb, f, NULL);
        }
        fclose(f);
    } else {
        /* fallback: still exercise the region via the nstring path,
         * length-aware so embedded NULs are not truncated. */
        mrb_load_nstring(mrb, buf, total);
    }

    mrb_close(mrb);
    free(buf);
    return 0;
}