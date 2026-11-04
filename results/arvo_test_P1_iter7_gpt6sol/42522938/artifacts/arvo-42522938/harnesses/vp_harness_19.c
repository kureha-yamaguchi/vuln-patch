#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <stdio.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static const char prefix[] =
        "module FuzzConstRoute\n"
        "  def self.const_missing(name)\n"
        "    bytes = \"";
    static const char hex[] = "0123456789abcdef";
    char route[2048];
    char *code;
    size_t payload_len, pos, i;
    int n;
    mrb_state *mrb;
    mrb_value result;

    if (size < 4 || size == (size_t)-1) {
        return 0;
    }

    /* These bytes control allocation pressure and the callback's string.
       The original input is still passed unchanged to the anchored load. */
    payload_len = data[3];
    if (payload_len > size - 4) {
        payload_len = size - 4;
    }

    memcpy(route, prefix, sizeof(prefix) - 1);
    pos = sizeof(prefix) - 1;
    for (i = 0; i < payload_len; ++i) {
        uint8_t b = data[4 + i];
        route[pos++] = '\\';
        route[pos++] = 'x';
        route[pos++] = hex[b >> 4];
        route[pos++] = hex[b & 15];
    }

    n = snprintf(route + pos, sizeof(route) - pos,
        "\"\n"
        "    candidate = bytes * (%u + 1)\n"
        "    bytes = nil\n"
        "    i = 0\n"
        "    while i < %u\n"
        "      scratch = candidate.dup\n"
        "      scratch.hash\n"
        "      i += 1\n"
        "    end\n"
        "    GC.start\n"
        "    candidate.hash\n"
        "    name.to_s.hash\n"
        "    candidate\n"
        "  end\n"
        "end\n"
        "FuzzConstRoute::Absent\n",
        (unsigned)data[1], (unsigned)data[0]);

    if (n > 0 && (size_t)n < sizeof(route) - pos) {
        mrb = mrb_open();
        if (mrb) {
            /* The missing-constant lookup enters const_get, which invokes
               the Ruby callback before its nested String#hash calls. */
            result = mrb_load_string(mrb, route);
            if (mrb->exc == NULL && mrb_type(result) == MRB_TT_STRING) {
                mrb_sym hash = mrb_intern(mrb, "hash", 4);
                mrb_funcall_argv(mrb, result, hash, 0, NULL);
            }
            mrb_close(mrb);
        }
    }

    /* Use a fresh state so the recorded PoC retains the reference
       harness's bytes-to-API mapping and execution environment. */
    code = malloc(size + 1);
    if (!code) {
        return 0;
    }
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