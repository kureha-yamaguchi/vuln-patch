#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>
#include <stdio.h>

/* Public API declaration from src/hash.c. */
MRB_API void mrb_hash_merge(mrb_state *mrb, mrb_value hash1, mrb_value hash2);

static size_t
append_text(char *out, size_t pos, const char *text)
{
    size_t len = strlen(text);
    memcpy(out + pos, text, len);
    return pos + len;
}

static size_t
append_ruby_bytes(char *out, size_t pos, const uint8_t *bytes, size_t len)
{
    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < len; i++) {
        out[pos++] = '\\';
        out[pos++] = 'x';
        out[pos++] = hex[bytes[i] >> 4];
        out[pos++] = hex[bytes[i] & 15];
    }
    return pos;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > ((size_t)-1 - 2048) / 4) {
        return 0;
    }

    char *source = malloc(size * 4 + 2048);
    char *code = malloc(size + 1);
    if (!source || !code) {
        free(source);
        free(code);
        return 0;
    }

    /* Preserve the reference target's exact mapping for the anchored call. */
    memcpy(code, data, size);
    code[size] = '\0';

    size_t split = size / 2;
    char rounds[4];
    mrb_state *mrb = mrb_open();

    if (mrb) {
        size_t pos = 0;
        snprintf(rounds, sizeof(rounds), "%u", (unsigned)data[0]);

        pos = append_text(source, pos,
            "class FuzzArrayKey\n"
            "  def initialize(payload, rounds)\n"
            "    @payload = payload\n"
            "    @rounds = rounds\n"
            "  end\n"
            "  def hash\n"
            "    0\n"
            "  end\n"
            "  def payload\n"
            "    @payload\n"
            "  end\n"
            "  def eql?(other)\n"
            "    target = @payload\n"
            "    peer = other.payload\n"
            "    @payload = nil\n"
            "    GC.start\n"
            "    garbage = []\n"
            "    @rounds.times do |i|\n"
            "      garbage << (target + i.to_s)\n"
            "    end\n"
            "    target.hash\n"
            "    peer.hash\n"
            "    true\n"
            "  end\n"
            "end\n"
            "h = {}\n"
            "h[FuzzArrayKey.new(\"");
        pos = append_ruby_bytes(source, pos, data, split);
        pos = append_text(source, pos, "\", ");
        pos = append_text(source, pos, rounds);
        pos = append_text(source, pos, ")] = 1\nh\n");
        source[pos] = '\0';

        mrb_value left = mrb_load_string(mrb, source);
        if (mrb->exc == NULL) {
            mrb_gc_protect(mrb, left);

            pos = 0;
            snprintf(rounds, sizeof(rounds), "%u",
                     (unsigned)data[split]);
            pos = append_text(source, pos,
                "h = {}\n"
                "h[FuzzArrayKey.new(\"");
            pos = append_ruby_bytes(source, pos, data + split, size - split);
            pos = append_text(source, pos, "\", ");
            pos = append_text(source, pos, rounds);
            pos = append_text(source, pos, ")] = 2\nh\n");
            source[pos] = '\0';

            mrb_value right = mrb_load_string(mrb, source);
            if (mrb->exc == NULL) {
                mrb_gc_protect(mrb, right);
                /* Two single-entry Hashes stay in the array representation.
                   Merging them invokes the object-key eql? callback there. */
                mrb_hash_merge(mrb, left, right);
            }
        }
        mrb_close(mrb);
    }

    /* Run the recorded source unchanged in a fresh state, as in the
       reference target, after exercising the sibling route. */
    mrb = mrb_open();
    if (mrb) {
        mrb_load_string(mrb, code);
        mrb_close(mrb);
    }

    free(source);
    free(code);
    return 0;
}