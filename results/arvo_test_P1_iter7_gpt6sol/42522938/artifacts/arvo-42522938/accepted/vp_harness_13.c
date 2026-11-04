#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stdio.h>

static char *
append_escaped_byte(char *p, uint8_t byte)
{
    static const char hex[] = "0123456789abcdef";
    *p++ = '\\';
    *p++ = 'x';
    *p++ = hex[byte >> 4];
    *p++ = hex[byte & 15];
    return p;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] =
        "class FuzzArrayKey\n"
        "  def initialize(s)\n"
        "    @s = s\n"
        "  end\n"
        "  def hash\n"
        "    0\n"
        "  end\n"
        "  def text\n"
        "    @s\n"
        "  end\n"
        "  def eql?(other)\n"
        "    s = @s + other.text\n"
        "    if ($ar_mode & 1) != 0\n"
        "      s = s + @s\n"
        "    end\n"
        "    GC.start\n"
        "    s.hash\n"
        "    @s.hash\n"
        "    other.text.hash\n"
        "    ($ar_mode & 2) == 0\n"
        "  end\n"
        "end\n"
        "class Object\n"
        "  def initialize\n"
        "    h = {}\n"
        "    a = FuzzArrayKey.new($ar_left)\n"
        "    b = FuzzArrayKey.new($ar_right)\n"
        "    h[a] = $ar_left\n"
        "    h[b] = $ar_right\n"
        "    h[FuzzArrayKey.new($ar_left)] = $ar_right\n"
        "  end\n"
        "end\n"
        "$ar_mode = ";
    static const char left[] = "\n$ar_left = \"";
    static const char right[] = "\"\n$ar_right = \"";
    static const char tail[] = "\"\n";
    char mode[6];
    char *code, *scaffold, *p;
    mrb_state *mrb;
    unsigned int control;
    size_t i, capacity;

    if (size == 0 || size > 65536) {
        return 0;
    }

    /* Preserve the reference target's exact bytes-to-source mapping. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    control = (unsigned int)data[0];
    if (size > 1) control |= (unsigned int)data[1] << 8;
    snprintf(mode, sizeof(mode), "%u", control);

    capacity = sizeof(prefix) + sizeof(left) + sizeof(right) +
               sizeof(tail) + sizeof(mode) + 4 * size + 16 + 1;
    scaffold = malloc(capacity);
    if (!scaffold) {
        free(code);
        return 0;
    }

    p = scaffold;
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;
    memcpy(p, mode, strlen(mode));
    p += strlen(mode);
    memcpy(p, left, sizeof(left) - 1);
    p += sizeof(left) - 1;
    for (i = 0; i < size; ++i) {
        p = append_escaped_byte(p, data[i]);
    }
    memcpy(p, right, sizeof(right) - 1);
    p += sizeof(right) - 1;
    p = append_escaped_byte(p, data[0]);
    p = append_escaped_byte(p, data[size > 1 ? 1 : 0]);
    p = append_escaped_byte(p, data[size / 2]);
    p = append_escaped_byte(p, data[size - 1]);
    memcpy(p, tail, sizeof(tail) - 1);
    p += sizeof(tail) - 1;
    *p = '\0';

    /* Object#initialize performs a few insertions in a small Hash. Distinct
       object keys make ar_set enter the Ruby eql? callback. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, scaffold);
        if (!mrb->exc) {
            (void)mrb_obj_new(mrb, mrb->object_class, 0, NULL);
        }
        mrb_close(mrb);
    }
    free(scaffold);

    /* Run the unmodified PoC source in a fresh state, as in the reference. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}