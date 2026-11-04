#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H1: while/until loop with constant / peephole-foldable condition plus
 * break/next inside -> codegen(NODE_WHILE) -> loop_pop -> dispatch_linked ->
 * dispatch. The break/next chain recorded in loopinfo may contain a stale
 * pos0 after genjmp2 rewinds s->pc for a constant loop condition.
 *
 * New route: we drive the SAME fuzz bytes through a configured mrbc_context
 * (filename set, dump_result + no_exec) via mrb_load_nstring_cxt FIRST.
 * That makes mrb_load_exec compile the program and call mrb_codedump_all,
 * which walks every generated jump offset the codegen chain wrote -- a path
 * the generic reference target (NULL context, always-exec) never takes.
 * Then we execute the same program normally so the fixed build can explore.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* Carve a 1-byte "dialect" selector controlling which loop wrapper we
       splice around the fuzz payload. Give libFuzzer the whole range. */
    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    /* Fixed loop-construct headers that force the H1 branch (constant /
       foldable condition, break/next inside). The fuzz payload is spliced
       in as the loop body so the fuzzer owns the inner statements. */
    static const char *pre[] = {
        "while 1\n",                 /* constant condition */
        "until nil\n",               /* constant condition */
        "while 1*1\n",               /* peephole-foldable condition */
        "while true\nbreak if nil\n", /* break with foldable guard */
        "until false\nnext if 1\n",   /* next with foldable guard */
        "while (1 and 2)\n",         /* short-circuit foldable condition */
        "x=0; while x=~0\n",         /* op condition rewinding pc */
        "",                          /* let payload stand alone */
    };
    const int n_pre = (int)(sizeof(pre) / sizeof(pre[0]));
    const char *head = pre[mode % n_pre];
    size_t head_len = strlen(head);
    const char *tail = "\nend\n";
    size_t tail_len = strlen(tail);

    char *code = (char *)malloc(head_len + body_len + tail_len + 1);
    if (!code) return 0;
    memcpy(code, head, head_len);
    memcpy(code + head_len, body, body_len);
    /* only append the closing end if we actually opened a loop */
    size_t total;
    if (head_len > 0) {
        memcpy(code + head_len + body_len, tail, tail_len);
        total = head_len + body_len + tail_len;
    } else {
        total = head_len + body_len;
    }
    code[total] = '\0';

    /* ---- Route 1: compile-only + dump via configured mrbc_context ---- */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrbc_context *c = mrbc_context_new(mrb);
            if (c) {
                mrbc_filename(mrb, c, "h1_while.rb");
                c->dump_result = TRUE;   /* mrb_codedump_all walks jump offsets */
                c->no_exec = TRUE;       /* stop before VM run, isolate codegen */
                /* same bytes-to-API mapping as the reference harness:
                   raw buffer + explicit length, no re-encoding */
                mrb_load_nstring_cxt(mrb, code, total, c);
                mrbc_context_free(mrb, c);
            }
            mrb_close(mrb);
        }
    }

    /* ---- Route 2: execute the same program (anchors the H1 crash site) ---- */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_nstring(mrb, code, total);
            mrb_close(mrb);
        }
    }

    free(code);
    return 0;
}