#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdint.h>
#include <stdio.h>

/* Declared in the supplied src/string.c excerpt. */
uint32_t mrb_str_hash(mrb_state *mrb, mrb_value str);

static void append_escaped(char *dst, size_t *pos,
                           const uint8_t *src, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    size_t i;

    for (i = 0; i < len; ++i) {
        dst[(*pos)++] = '\\';
        dst[(*pos)++] = 'x';
        dst[(*pos)++] = hex[src[i] >> 4];
        dst[(*pos)++] = hex[src[i] & 15];
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const char prefix[] = "$probe_blob = \"";
    static const char middle[] = "\"\n$probe_pad = \"";
    static const char numbers[] = "\"\n$probe_rounds = ";
    static const char width[] = "$probe_width = ";
    static const char tail[] =
        "module ConstProbe\n"
        "  def self.const_missing(name)\n"
        "    key = $probe_blob.dup\n"
        "    i = 0\n"
        "    while i < $probe_rounds\n"
        "      ($probe_pad + (\"x\" * $probe_width) + i.to_s).hash\n"
        "      i += 1\n"
        "    end\n"
        "    GC.start\n"
        "    key.hash\n"
        "    name.to_s.hash\n"
        "    key\n"
        "  end\n"
        "end\n"
        "ConstProbe::Missing\n";
    char *code;
    mrb_state *mrb;

    if (size < 1 || size == (size_t)-1) return 0;

    /* Preserve the reference target's exact bytes-to-source mapping. */
    code = malloc(size + 1);
    if (!code) return 0;
    memcpy(code, data, size);
    code[size] = '\0';

    if (size >= 2) {
        size_t payload = size - 2;
        size_t split = payload / 2;
        size_t overhead = sizeof(prefix) + sizeof(middle) +
                          sizeof(numbers) + sizeof(width) +
                          sizeof(tail) + 48;
        char *script = NULL;

        if (size <= ((size_t)-1 - overhead) / 4)
            script = malloc(size * 4 + overhead);

        if (script) {
            size_t pos = 0;
            int written;
            mrb_value result;

            memcpy(script + pos, prefix, sizeof(prefix) - 1);
            pos += sizeof(prefix) - 1;
            append_escaped(script, &pos, data + 2, split);

            memcpy(script + pos, middle, sizeof(middle) - 1);
            pos += sizeof(middle) - 1;
            append_escaped(script, &pos, data + 2 + split, payload - split);

            memcpy(script + pos, numbers, sizeof(numbers) - 1);
            pos += sizeof(numbers) - 1;
            written = snprintf(script + pos, size * 4 + overhead - pos,
                               "%u\n", (unsigned)data[0]);
            pos += (size_t)written;

            memcpy(script + pos, width, sizeof(width) - 1);
            pos += sizeof(width) - 1;
            written = snprintf(script + pos, size * 4 + overhead - pos,
                               "%u\n", (unsigned)data[1]);
            pos += (size_t)written;

            memcpy(script + pos, tail, sizeof(tail));

            /*
             * Exercise const_get's const_missing dispatch, GC, and nested
             * String#hash before replaying the unmodified source.
             */
            mrb = mrb_open();
            if (mrb) {
                result = mrb_load_string_cxt(mrb, script, NULL);
                if (!mrb->exc && mrb_type(result) == MRB_TT_STRING)
                    (void)mrb_str_hash(mrb, result);
                mrb_close(mrb);
            }
            free(script);
        }
    }

    /* A fresh state keeps the recorded PoC's original execution intact. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }
    free(code);
    return 0;
}