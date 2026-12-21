#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* Public entry point declared in the supplied mruby API material. */
MRB_API mrb_value mrb_load_proc(mrb_state *mrb, const struct RProc *proc);

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  char *code;
  mrb_state *mrb;
  struct mrb_parser_state *parser;

  if (size == 0 || size > 1024 * 1024) return 0;

  /* Preserve the reference target's bytes-to-string mapping. */
  code = malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  mrb = mrb_open();
  if (!mrb) {
    free(code);
    return 0;
  }

  /*
   * Compile the same source, then enter the VM through mrb_load_proc
   * before taking the reference target's top-level execution path.
   * Avoid the RITE parser: malformed images can fail before VM execution.
   */
  parser = mrb_parse_nstring(mrb, code, strlen(code), NULL);
  if (parser) {
    struct RProc *proc = NULL;

    if (parser->tree && !parser->nerr)
      proc = mrb_generate_code(mrb, parser);
    mrb_parser_free(parser);

    if (proc)
      (void)mrb_load_proc(mrb, proc);
  }

  (void)mrb_load_string(mrb, code);

  mrb_close(mrb);
  free(code);
  return 0;
}