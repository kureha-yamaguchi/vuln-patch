#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char head[] =
        "class RehashFuzzKey\n"
        "  def initialize(s, n)\n"
        "    @s = s\n"
        "    @n = n\n"
        "    @calls = 0\n"
        "  end\n"
        "  def hash\n"
        "    @calls += 1\n"
        "    return 0 if @calls == 1\n"
        "    old = @s\n"
        "    @s = old + \"!\"\n"
        "    junk = []\n"
        "    @n.times { |i| junk << (i.to_s + old) }\n"
        "    GC.start\n"
        "    old.hash\n"
        "  end\n"
        "  def eql?(other)\n"
        "    equal?(other)\n"
        "  end\n"
        "end\n"
        "s = \"";
    static const char middle[] = "\"\nkey = RehashFuzzKey.new(s, ";
    static const char tail[] =
        ")\n"
        "h = {}\n"
        "i = 0\n"
        "while i < 20\n"
        "  h[i] = i\n"
        "  i += 1\n"
        "end\n"
        "h[key] = 1\n"
        "s = nil\n"
        "h.rehash\n"
        "key\n";
    static const char hex[] = "0123456789abcdef";

    if (size < 1 || size > 32768) return 0;

    /* Preserve the reference target's exact bytes-to-source mapping. */
    char *raw = malloc(size + 1);
    if (!raw) return 0;
    memcpy(raw, data, size);
    raw[size] = '\0';

    char count[4];
    int count_len = snprintf(count, sizeof(count), "%u", (unsigned)data[0]);
    if (count_len < 1 || count_len >= (int)sizeof(count)) {
        free(raw);
        return 0;
    }

    size_t payload_len = size - 1;
    size_t capacity = sizeof(head) - 1 + 4 * payload_len
                    + sizeof(middle) - 1 + (size_t)count_len
                    + sizeof(tail);
    char *variant = malloc(capacity);
    if (!variant) {
        free(raw);
        return 0;
    }

    size_t pos = 0;
    memcpy(variant + pos, head, sizeof(head) - 1);
    pos += sizeof(head) - 1;
    for (size_t i = 1; i < size; ++i) {
        variant[pos++] = '\\';
        variant[pos++] = 'x';
        variant[pos++] = hex[data[i] >> 4];
        variant[pos++] = hex[data[i] & 15];
    }
    memcpy(variant + pos, middle, sizeof(middle) - 1);
    pos += sizeof(middle) - 1;
    memcpy(variant + pos, count, (size_t)count_len);
    pos += (size_t)count_len;
    memcpy(variant + pos, tail, sizeof(tail) - 1);
    pos += sizeof(tail) - 1;
    variant[pos] = '\0';

    mrb_state *mrb = mrb_open();
    if (mrb) {
        /* Exercise an existing object key through Hash#rehash first. */
        mrb_value key = mrb_load_string(mrb, variant);
        if (mrb->exc == NULL) {
            /* Re-enter the same fuzz-controlled callback through a separate
             * public API before replaying the unmodified source. */
            mrb_funcall_argv(mrb, key, MRB_SYM(hash), 0, NULL);
        }
        mrb->exc = NULL;
        mrb_load_string(mrb, raw);
        mrb_close(mrb);
    }

    free(variant);
    free(raw);
    return 0;
}