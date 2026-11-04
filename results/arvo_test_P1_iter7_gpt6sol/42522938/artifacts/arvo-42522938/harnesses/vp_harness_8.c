#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdio.h>

MRB_API mrb_value mrb_hash_get(mrb_state *mrb, mrb_value hash, mrb_value key);

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  static const char hex[] = "0123456789ABCDEF";
  static const char prefix[] =
    "class LookupProbe\n"
    "  def initialize\n"
    "    @bytes = (\"";
  static const char suffix[] =
    "\").dup\n"
    "    @armed = false\n"
    "  end\n"
    "  def arm\n"
    "    @armed = true\n"
    "  end\n"
    "  def hash\n"
    "    return 19 unless @armed\n"
    "    victim = @bytes.dup\n"
    "    @bytes = @bytes + 'x'\n"
    "    %u.times { |i| ('z' * %u) + i.to_s }\n"
    "    GC.start\n"
    "    victim.hash\n"
    "    19\n"
    "  end\n"
    "end\n"
    "$lookup_probe = LookupProbe.new\n"
    "h = {}\n"
    "16.times { |i| h[i] = i }\n"
    "h[$lookup_probe] = 123\n"
    "$lookup_probe.arm\n"
    "$lookup_hash = h\n"
    "h\n";
  char scaffold[2048];
  char *code;
  size_t pos, seed_len, i;
  int written;
  mrb_state *variant, *anchor;

  if (size == 0 || size == (size_t)-1) return 0;

  code = (char *)malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  memcpy(scaffold, prefix, sizeof(prefix) - 1);
  pos = sizeof(prefix) - 1;
  seed_len = size < 32 ? size : 32;
  for (i = 0; i < seed_len; ++i) {
    scaffold[pos++] = '\\';
    scaffold[pos++] = 'x';
    scaffold[pos++] = hex[data[i] >> 4];
    scaffold[pos++] = hex[data[i] & 15];
  }

  written = snprintf(scaffold + pos, sizeof(scaffold) - pos, suffix,
                     (unsigned)data[0],
                     (unsigned)(size > 1 ? data[1] : 0));
  if (written >= 0 && (size_t)written < sizeof(scaffold) - pos) {
    variant = mrb_open();
    if (variant) {
      mrb_value hash = mrb_load_string(variant, scaffold);
      if (!variant->exc) {
        mrb_value key = mrb_load_string(variant, "$lookup_probe");
        if (!variant->exc) {
          /* Lookup invokes the armed object's hash callback, then String#hash. */
          (void)mrb_hash_get(variant, hash, key);
        }
      }
      mrb_close(variant);
    }
  }

  /* Replay the complete input with the reference harness's byte mapping and
     a fresh interpreter, after exercising the lookup route. */
  anchor = mrb_open();
  if (anchor) {
    mrb_load_string(anchor, code);
    mrb_close(anchor);
  }
  free(code);
  return 0;
}