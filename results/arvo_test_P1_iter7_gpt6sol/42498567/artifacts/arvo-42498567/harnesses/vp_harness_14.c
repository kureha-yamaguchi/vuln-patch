#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stdio.h>

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static const char prefix[] = "def f(x = (begin\n";
  static const char suffix[] = "\nend)); nil; end";
  static const char statement[] = "a = 0;\n";
  const size_t prefix_len = sizeof(prefix) - 1;
  const size_t suffix_len = sizeof(suffix) - 1;
  const size_t statement_len = sizeof(statement) - 1;
  size_t count, wrapped_len, generated_len, i;
  char *code, *wrapped, *generated, *p;
  mrb_state *mrb;
  mrbc_context *ctx;
  FILE *fp;
  int file_loaded = 0;

  if (size == 0 || size > (size_t)-1 - prefix_len - suffix_len - 1) {
    return 0;
  }

  /* Preserve the reference target's exact bytes-to-string mapping. */
  code = malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  wrapped_len = prefix_len + size + suffix_len;
  wrapped = malloc(wrapped_len + 1);
  if (!wrapped) {
    free(code);
    return 0;
  }
  memcpy(wrapped, prefix, prefix_len);
  memcpy(wrapped + prefix_len, data, size);
  memcpy(wrapped + prefix_len + size, suffix, suffix_len);
  wrapped[wrapped_len] = '\0';

  /* The full 16-bit value controls the length of a valid default expression. */
  count = data[0];
  if (size > 1) count |= (size_t)data[1] << 8;
  generated_len = prefix_len + count * statement_len + suffix_len;
  generated = malloc(generated_len + 1);
  if (!generated) {
    free(wrapped);
    free(code);
    return 0;
  }
  p = generated;
  memcpy(p, prefix, prefix_len);
  p += prefix_len;
  for (i = 0; i < count; ++i) {
    memcpy(p, statement, statement_len);
    p += statement_len;
  }
  memcpy(p, suffix, suffix_len);
  generated[generated_len] = '\0';

  mrb = mrb_open();
  if (!mrb) goto cleanup_buffers;
  ctx = mrbc_context_new(mrb);
  if (!ctx) {
    mrb_close(mrb);
    goto cleanup_buffers;
  }
  ctx->no_exec = 1;

  /* A distinct file-loader route compiles a valid, length-controlled
     optional-argument initializer before the original crash anchor. */
  fp = tmpfile();
  if (fp) {
    if (fwrite(generated, 1, generated_len, fp) == generated_len) {
      rewind(fp);
      mrb_load_file_cxt(mrb, fp, ctx);
      file_loaded = 1;
    }
    fclose(fp);
  }
  if (!file_loaded) {
    /* Keep the alternate route in memory if the sandbox has no temp file. */
    mrb_load_exec(mrb,
                  mrb_parse_nstring(mrb, generated, generated_len, ctx),
                  ctx);
  }
  mrb->exc = NULL;

  /* Also expose the unmodified fuzz bytes inside the fixed H2 scaffold. */
  mrb_load_nstring_cxt(mrb, wrapped, wrapped_len, ctx);
  mrb->exc = NULL;

  /* Run the recorded PoC through precisely the reference API mapping. */
  mrb_load_string(mrb, code);

  mrbc_context_free(mrb, ctx);
  mrb_close(mrb);

cleanup_buffers:
  free(generated);
  free(wrapped);
  free(code);
  return 0;
}