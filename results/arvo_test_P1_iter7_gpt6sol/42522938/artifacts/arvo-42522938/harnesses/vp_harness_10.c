#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stdio.h>

static const char prefix[] =
    "class RehashFuzzKey\n"
    "  def initialize(blob, count)\n"
    "    @blob = blob\n"
    "    @count = count\n"
    "    @armed = false\n"
    "  end\n"
    "  def arm\n"
    "    @blob = @blob + @blob\n"
    "    @armed = true\n"
    "  end\n"
    "  def hash\n"
    "    return 7 unless @armed\n"
    "    s = @blob.dup\n"
    "    allocations = []\n"
    "    i = 0\n"
    "    while i < @count\n"
    "      allocations << (s + i.to_s)\n"
    "      i += 1\n"
    "    end\n"
    "    GC.start\n"
    "    s.hash\n"
    "  end\n"
    "  def eql?(other)\n"
    "    equal?(other)\n"
    "  end\n"
    "end\n"
    "h = {}\n"
    "i = 0\n"
    "while i < 24\n"
    "  h[i] = i\n"
    "  i += 1\n"
    "end\n"
    "key = RehashFuzzKey.new(\"";

static const char suffix[] =
    ")\n"
    "h[key] = 1\n"
    "key.arm\n"
    "h.rehash\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char hex[] = "0123456789abcdef";
    char *code, *source, *p;
    char count[4];
    size_t blob_len, available, offset, source_len, i;
    mrb_state *mrb;
    int count_len;

    if (size < 5 || size > 32768) return 0;

    /* Preserve the reference target's complete bytes-to-source mapping. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    /* The full byte ranges select allocation pressure, string length, and
       the starting position of a window in the fuzz input. */
    blob_len = data[1];
    available = size - 4;
    offset = (((size_t)data[2] << 8) | data[3]) % available;
    count_len = snprintf(count, sizeof(count), "%u", (unsigned)data[0]);

    source_len = sizeof(prefix) - 1 + 4 * blob_len +
                 2 + (size_t)count_len + sizeof(suffix) - 1;
    source = malloc(source_len + 1);
    if (!source) {
        free(code);
        return 0;
    }

    p = source;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;
    for (i = 0; i < blob_len; ++i) {
        uint8_t byte = data[4 + (offset + i) % available];
        *p++ = '\\';
        *p++ = 'x';
        *p++ = hex[byte >> 4];
        *p++ = hex[byte & 15];
    }
    *p++ = '"';
    *p++ = ',';
    memcpy(p, count, (size_t)count_len);
    p += count_len;
    memcpy(p, suffix, sizeof(suffix) - 1);
    p += sizeof(suffix) - 1;
    *p = '\0';

    mrb = mrb_open();
    if (mrb) {
        /* Exercise an existing object key through Hash#rehash before
           executing the unmodified PoC-shaped source. */
        mrb_load_exec(mrb, mrb_parse_nstring(mrb, source,
                                             (size_t)(p - source), NULL),
                      NULL);
        if (mrb->exc) mrb->exc = NULL;
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(source);
    free(code);
    return 0;
}