#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

/*
 * New route into codegen (genjmp2 / dispatch / dispatch_linked):
 *   mrb_load_file_cxt -> mrb_parse_file -> mrb_load_exec -> mrb_generate_code
 * using an explicit mrbc_context (capture_errors, no_exec, filename),
 * then mrb_load_detect_file_cxt on the same bytes, and finally the
 * string-based mrb_load_string_cxt with execution enabled.
 * Bytes are passed through unchanged (NUL-terminated string semantics,
 * same as the reference harness), only the transport differs (FILE*).
 */

static FILE *make_file(const char *code, size_t len) {
  FILE *f = tmpfile();
  if (!f) return NULL;
  if (len > 0 && fwrite(code, 1, len, f) != len) {
    fclose(f);
    return NULL;
  }
  rewind(f);
  return f;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) {
    return 0;
  }
  char *code = malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';
  size_t len = strlen(code);

  mrb_state *mrb = mrb_open();
  if (!mrb) {
    free(code);
    return 0;
  }

  /* Route 1: file-based loader, compile only, errors captured. */
  {
    FILE *f = make_file(code, len);
    if (f) {
      mrbc_context *c = mrbc_context_new(mrb);
      if (c) {
        mrbc_filename(mrb, c, "fuzz_file.rb");
        c->capture_errors = TRUE;
        c->no_exec = TRUE;
        mrb_load_file_cxt(mrb, f, c);
        mrb->exc = NULL;
        mrbc_context_free(mrb, c);
      }
      fclose(f);
    }
  }

  /* Route 2: detect-file loader (text vs. RITE binary detection). */
  {
    FILE *f = make_file(code, len);
    if (f) {
      mrbc_context *c = mrbc_context_new(mrb);
      if (c) {
        mrbc_filename(mrb, c, "fuzz_detect.rb");
        c->capture_errors = TRUE;
        c->no_exec = TRUE;
        mrb_load_detect_file_cxt(mrb, f, c);
        mrb->exc = NULL;
        mrbc_context_free(mrb, c);
      }
      fclose(f);
    }
  }

  /* Route 3: string loader with a context, executing the result. */
  {
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
      mrbc_filename(mrb, c, "fuzz_str.rb");
      mrb_load_string_cxt(mrb, code, c);
      mrb->exc = NULL;
      mrbc_context_free(mrb, c);
    }
  }

  mrb_close(mrb);
  free(code);
  return 0;
}