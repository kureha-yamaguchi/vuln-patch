#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * H5: case/when jump-chain walk (codegen NODE_CASE -> dispatch / dispatch_linked).
 *
 * Route:
 *   1) The raw fuzz bytes (same mapping as the reference harness) go through
 *      mrbc_context_new + mrb_parse_nstring + mrb_generate_code, compile-only.
 *      This reaches dispatch without mrb_load_exec and without running the code.
 *   2) The same bytes are spliced into several case/when containers and compiled.
 *      The containers include subject and subject-less forms, literal and splat
 *      when-values, and case nested inside loops, `||` and methods. The fuzzer
 *      owns the when list.
 *   3) Finally the reference anchor is called: mrb_load_string on the raw bytes.
 */

static void compile_only(mrb_state *mrb, const char *src, size_t len)
{
  mrbc_context *c = mrbc_context_new(mrb);
  struct mrb_parser_state *p;

  if (!c) return;
  c->no_exec = TRUE;
  p = mrb_parse_nstring(mrb, src, len, c);
  if (p) {
    if (p->tree && p->nerr == 0) {
      (void)mrb_generate_code(mrb, p);
    }
    mrb_parser_free(p);
  }
  mrb->exc = NULL;
  mrbc_context_free(mrb, c);
}

static const char *const PRE[] = {
  "case x; when ",
  "case; when ",
  "while 1; case y; when ",
  "1 || (case; when ",
  "def m; case z; when ",
  "case *a; when ",
};
static const char *const POST[] = {
  "; 1; else; 2; end",
  "; nil; end",
  "; break; else; end; end",
  "; end)",
  "; end; end",
  "; *b; 3; else; end",
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static mrb_state *mrb = NULL;
  if (mrb == NULL) {
    mrb = mrb_open();
    if (mrb == NULL) return 0;
  }

  if (size < 1) return 0;

  /* NUL-terminated copy of the raw fuzz bytes, exactly like the reference. */
  char *code = (char *)malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  /* New route #1: compile-only the raw bytes (reaches dispatch via
   * mrb_generate_code without executing). */
  compile_only(mrb, code, size);

  /* New route #2: build case/when containers and splice the fuzz bytes into
   * the when-value list, then compile. The first carved byte picks the frame. */
  {
    unsigned sel = (unsigned)data[0] % (sizeof(PRE) / sizeof(PRE[0]));
    const char *pre = PRE[sel];
    const char *post = POST[sel];
    size_t plen = strlen(pre);
    size_t qlen = strlen(post);
    size_t total = plen + size + qlen;
    char *buf = (char *)malloc(total + 1);
    if (buf) {
      memcpy(buf, pre, plen);
      memcpy(buf + plen, data, size);
      memcpy(buf + plen + size, post, qlen);
      buf[total] = '\0';
      compile_only(mrb, buf, total);
      free(buf);
    }
  }

  /* Anchor: reference bytes-to-API mapping. On the vulnerable build this
   * reproduces the recorded crash; on the fixed build the routes above run. */
  mrb_load_string(mrb, code);
  mrb->exc = NULL;

  free(code);
  return 0;
}