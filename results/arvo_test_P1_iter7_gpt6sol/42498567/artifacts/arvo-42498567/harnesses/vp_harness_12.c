#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static const char prefix[] = "obj = nil; obj&.m(begin\n";
  static const char suffix[] = "\nend)";
  const size_t prefix_len = sizeof(prefix) - 1;
  const size_t suffix_len = sizeof(suffix) - 1;
  char *code;
  char *wrapped;
  size_t wrapped_len;
  mrb_state *mrb;

  if (size < 1 || size > (size_t)-1 - prefix_len - suffix_len - 1) {
    return 0;
  }

  /* Preserve the reference harness's byte-for-byte C-string mapping. */
  code = malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  /* Exercise the safe-navigation jump through an explicit-length,
   * compile-only route before replaying the original input. */
  wrapped_len = prefix_len + size + suffix_len;
  wrapped = malloc(wrapped_len + 1);
  if (wrapped) {
    mrbc_context context;
    struct mrb_parser_state *parser;

    memcpy(wrapped, prefix, prefix_len);
    memcpy(wrapped + prefix_len, data, size);
    memcpy(wrapped + prefix_len + size, suffix, suffix_len);
    wrapped[wrapped_len] = '\0';

    mrb = mrb_open();
    if (mrb) {
      memset(&context, 0, sizeof(context));
      context.no_exec = 1;
      context.filename = "safe-navigation.rb";

      parser = mrb_parse_nstring(mrb, wrapped, wrapped_len, &context);
      if (parser) {
        (void)mrb_parser_get_filename(
          parser, parser->current_filename_index);
        mrb_parser_free(parser);
      }

      (void)mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, &context);
      mrb_close(mrb);
    }
    free(wrapped);
  }

  /* Use a fresh state so the recorded PoC reaches mrb_load_string under
   * the same conditions as in the reference harness. */
  mrb = mrb_open();
  if (mrb) {
    (void)mrb_load_string(mrb, code);
    mrb_close(mrb);
  }
  free(code);
  return 0;
}