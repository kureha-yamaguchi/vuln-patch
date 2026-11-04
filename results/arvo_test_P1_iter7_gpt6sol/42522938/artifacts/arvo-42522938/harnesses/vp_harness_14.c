#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const char hex[] = "0123456789abcdef";
  size_t sample, capacity, pos;
  char *variant, *code;
  int written;
  mrb_state *mrb;

  if (size < 4 || size > 16384) return 0;

  /* Build Ruby source that exercises direct String keys before replaying the
   * unmodified input. The C-created key below contains the entire input. */
  sample = size < 96 ? size : 96;
  capacity = 2048 + sample * 4;
  variant = (char *)malloc(capacity);
  if (!variant) return 0;

  pos = 0;
  memcpy(variant + pos, "seed = \"", sizeof("seed = \"") - 1);
  pos += sizeof("seed = \"") - 1;
  for (size_t i = 0; i < sample; ++i) {
    variant[pos++] = '\\';
    variant[pos++] = 'x';
    variant[pos++] = hex[data[i] >> 4];
    variant[pos++] = hex[data[i] & 15];
  }

  written = snprintf(
      variant + pos, capacity - pos,
      "\"\n"
      "n = %u\n"
      "mode = %u\n"
      "pressure = %u\n"
      "h = {}\n"
      "retained = []\n"
      "i = 0\n"
      "while i < n\n"
      "  k = seed.dup\n"
      "  k << i.to_s\n"
      "  shared = k.dup\n"
      "  retained << k\n"
      "  if (mode & 1) != 0\n"
      "    k.replace(seed)\n"
      "  else\n"
      "    k << seed\n"
      "  end\n"
      "  shared << seed if (mode & 2) != 0\n"
      "  garbage = (seed + i.to_s) * pressure\n"
      "  GC.start if (mode & 32) != 0 && i == n / 2\n"
      "  h[shared] = garbage\n"
      "  shared.replace(seed) if (mode & 4) != 0\n"
      "  i += 1\n"
      "end\n"
      "h\n",
      (unsigned)data[0], (unsigned)data[1], (unsigned)data[2]);
  if (written < 0 || (size_t)written >= capacity - pos) {
    free(variant);
    return 0;
  }

  mrb = mrb_open();
  if (mrb) {
    mrb_value hash = mrb_load_string(mrb, variant);
    if (!mrb->exc) {
      mrb_value key, shared;
      mrb_gc_protect(mrb, hash);

      key = mrb_str_new(mrb, (const char *)data, (mrb_int)size);
      mrb_gc_protect(mrb, key);
      shared = mrb_str_dup(mrb, key);
      mrb_gc_protect(mrb, shared);

      mrb_hash_set(mrb, hash, shared, key);
      if (!mrb->exc) {
        (void)mrb_hash_get(mrb, hash, key);
        if (!mrb->exc) (void)mrb_hash_keys(mrb, hash);
      }
    }
    mrb_close(mrb);
  }
  free(variant);

  /* Preserve the reference target's exact bytes-to-API mapping and run its
   * source in a fresh state, so the recorded seed remains an effective anchor. */
  code = (char *)malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  mrb = mrb_open();
  if (mrb) {
    mrb_load_string(mrb, code);
    mrb_close(mrb);
  }
  free(code);
  return 0;
}