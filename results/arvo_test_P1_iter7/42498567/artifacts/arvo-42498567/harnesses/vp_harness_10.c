#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/*
 * H7: lambda_body — optional / keyword-argument default-value jump tables.
 *
 * Route taken that no accepted harness takes:
 *   - drive input through mrbc_context with no_exec + dump_result set, i.e.
 *     compile-only (mrb_generate_code via mrb_load_nstring_cxt -> mrb_load_exec),
 *     which runs mrb_codedump_all over the produced irep. That walks the jump
 *     offsets dispatch() wrote in lambda_body's optional/keyword tables without
 *     ever running the VM, so a stale/foldable default-arg jump link is codegen'd
 *     and then re-read by the dumper rather than only by dispatch itself.
 *
 * Scaffold: we wrap the fuzzer bytes into a method / lambda / block definition
 * whose signature carries optional args and keyword args with default values.
 * lambda_body builds a 3-byte-per-entry JMP table (dispatch(s, pos+i*3+1)) and a
 * per-keyword genjmp2_0(OP_JMPIF)/genjmp_0(OP_JMP) pair followed by dispatch().
 * The default expressions come straight from the fuzz payload, so the fuzzer owns
 * whether each default is a literal / foldable instruction that the peephole can
 * rewind — precisely the condition the root-cause statement names.
 *
 * The anchor (the PoC) still parses and reaches codegen->dispatch as before; the
 * splice only adds a def/lambda wrapper so lambda_body is on the stack too.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    /* carve a mode selector from the first byte: which def-shape wraps the body */
    unsigned mode = data[0] & 0x07;
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    /*
     * Build:  def __f(a=<P>, b=<P>, *r, k: <P>, m: <P>, **kw, &blk)
     *           <P>
     *         end
     * and sibling shapes (lambda / block) that all run through lambda_body.
     * <P> is the raw payload spliced in verbatim (fuzzer owns its content), so
     * optional / keyword default expressions are attacker-controlled literals or
     * foldable instructions.
     */

    const char *head;
    const char *tail;

    switch (mode) {
    case 0:
        head = "def __f(a=";
        tail = ",b=(";
        break;
    case 1:
        head = "__g = ->(a=";
        tail = ",k:(";
        break;
    case 2:
        head = "[].each { |a=";
        tail = ",k:(";
        break;
    case 3:
        head = "def __h(a=(";
        tail = "),*r,k:(";
        break;
    case 4:
        head = "def __i(a=";
        tail = ",b=nil,k:(";
        break;
    case 5:
        head = "__l = lambda { |a=";
        tail = ",k:(";
        break;
    case 6:
        head = "def __m(a=(";
        tail = "),b=(";
        break;
    default:
        head = "def __n(a=";
        tail = ",k:(";
        break;
    }

    /* middle/body connector + closer depend on shape; keep uniform enough
       that most shapes parse, while the fuzzer explores the ones that do. */
    const char *mid;
    const char *close;
    switch (mode) {
    case 0:
        mid  = "))\n";
        close = "\nend\n";
        break;
    case 1:
        mid  = "))\n";
        close = "\n}\n__g.call\n";
        break;
    case 2:
        mid  = "))\n";
        close = "\n}\n";
        break;
    case 3:
        mid  = "),m:(";  /* becomes k:(P),m:(P) -> two keyword defaults */
        close = "))\nend\n";
        break;
    case 4:
        mid  = "),m:(";
        close = "))\nend\n";
        break;
    case 5:
        mid  = "))\n";
        close = "\n}\n__l.call\n";
        break;
    case 6:
        mid  = "),k:(";
        close = "))\nend\n";
        break;
    default:
        mid  = "))\n";
        close = "\nend\n";
        break;
    }

    size_t hl = strlen(head);
    size_t tl = strlen(tail);
    size_t ml = strlen(mid);
    size_t cl = strlen(close);

    /* total: head + P + tail + P + mid + P + close  (payload used in 3 slots) */
    size_t total = hl + plen + tl + plen + ml + plen + cl;
    char *src = (char *)malloc(total + 1);
    if (!src) return 0;

    size_t off = 0;
    memcpy(src + off, head, hl); off += hl;
    memcpy(src + off, payload, plen); off += plen;
    memcpy(src + off, tail, tl); off += tl;
    memcpy(src + off, payload, plen); off += plen;
    memcpy(src + off, mid, ml); off += ml;
    memcpy(src + off, payload, plen); off += plen;
    memcpy(src + off, close, cl); off += cl;
    src[off] = '\0';

    mrb_state *mrb = mrb_open();
    if (!mrb) { free(src); return 0; }

    /* New route: compile-only context (no_exec) so mrb_generate_code builds the
       lambda_body jump tables and then mrb_codedump_all re-reads them, without
       entering the VM. This exercises the dumper over dispatch()'s output. */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        mrbc_filename(mrb, c, "h7_lambda_body");
        c->no_exec = TRUE;
        c->dump_result = TRUE;
        mrb_load_nstring_cxt(mrb, src, off, c);
        mrbc_context_free(mrb, c);
    } else {
        /* fallback: plain compile+run still reaches lambda_body -> dispatch */
        mrb_load_nstring(mrb, src, off);
    }

    mrb_close(mrb);
    free(src);
    return 0;
}