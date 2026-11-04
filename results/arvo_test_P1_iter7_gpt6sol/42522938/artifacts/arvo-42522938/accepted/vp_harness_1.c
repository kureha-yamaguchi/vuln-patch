#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdio.h>

static const char probe_prefix[] =
    "class RehashProbe\n"
    "  def initialize(bytes, pressure, mode)\n"
    "    @bytes = bytes\n"
    "    @pressure = pressure\n"
    "    @mode = mode\n"
    "    @armed = false\n"
    "  end\n"
    "  def arm\n"
    "    @armed = true\n"
    "  end\n"
    "  def hash\n"
    "    return 1 unless @armed\n"
    "    s = @bytes.dup\n"
    "    i = 0\n"
    "    while i < @pressure\n"
    "      t = s + i.to_s\n"
    "      t.hash\n"
    "      i += 1\n"
    "    end\n"
    "    GC.start if (@mode & 1) == 0\n"
    "    s = @bytes + s if (@mode & 2) != 0\n"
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
    "k = RehashProbe.new(\"";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char hex[] = "0123456789abcdef";
    char *code;
    char *probe;
    size_t payload_size, capacity, pos, i;
    int written;
    mrb_state *mrb;

    if (size < 3 || size > 16384) {
        return 0;
    }

    /* Preserve the reference target's mapping of the complete input. */
    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
    memcpy(code, data, size);
    code[size] = '\0';

    /*
     * The first two bytes control allocations and GC during the key's
     * hash method. Every remaining byte becomes part of its Ruby string.
     */
    payload_size = size - 2;
    capacity = sizeof(probe_prefix) + 4 * payload_size + 128;
    probe = malloc(capacity);
    if (!probe) {
        free(code);
        return 0;
    }

    pos = sizeof(probe_prefix) - 1;
    memcpy(probe, probe_prefix, pos);
    for (i = 0; i < payload_size; ++i) {
        uint8_t b = data[i + 2];
        probe[pos++] = '\\';
        probe[pos++] = 'x';
        probe[pos++] = hex[b >> 4];
        probe[pos++] = hex[b & 15];
    }

    written = snprintf(probe + pos, capacity - pos,
                       "\",%u,%u)\n"
                       "h[k] = 0\n"
                       "k.arm\n"
                       "h.rehash\n",
                       (unsigned)data[0], (unsigned)data[1]);
    if (written < 0 || (size_t)written >= capacity - pos) {
        free(probe);
        free(code);
        return 0;
    }

    /* Exercise rehash before replaying the unmodified source seed. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, probe);
        mrb_close(mrb);
    }

    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(probe);
    free(code);
    return 0;
}