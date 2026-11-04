#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>

/*
 * H2: ht_set table-mode hash with holes (comp_action path).
 *
 * Root cause: when a table-mode hash's index table is rebuilt (ea_compress +
 * ht_init, selected when size != ea_n_used, i.e. after deletions leave holes),
 * the code re-hashes every surviving key through obj_hash_code -> user #hash,
 * which can run incremental GC and sweep keys not yet re-inserted. The freed
 * RString buffer is then read by mrb_byte_hash_step.
 *
 * Anchor: identical byte-to-API mapping as the reference harness so the recorded
 * PoC still reaches the known site.
 * Exploration: before replaying the PoC bytes, run a scaffold that builds a
 * table-mode hash, deletes many keys (Hash#delete / shift -> holes), then
 * inserts keys whose #hash allocates and calls GC.step/GC.start, driving the
 * compress branch of ht_set while incremental GC is live. The scaffold body is
 * partly carved from the fuzz bytes so the fuzzer can vary insert/delete
 * interleaving and the #hash body.
 */

/* A Ruby scaffold that forces the table-mode compress/rebuild path. The two
 * %u fields (count, delete_count) are carved from the fuzz input so libFuzzer
 * drives the thresholds across AR_MAX_SIZE and the hole/compress branch. */
static const char *scaffold_template =
    "GC.start rescue nil\n"
    "class K\n"
    "  def initialize(i); @i=i; end\n"
    "  def hash\n"
    "    s=(\"x\"*((@i%%17)+1))\n"       /* allocate inside #hash */
    "    (GC.step rescue (GC.start rescue nil))\n"
    "    @i ^ s.length\n"
    "  end\n"
    "  def eql?(o); o.is_a?(K) && o.instance_variable_get(:@i)==@i; end\n"
    "  def ==(o); eql?(o); end\n"
    "end\n"
    "h = {}\n"
    "n = %u\n"
    "n = 4096 if n > 4096\n"
    "n.times { |i| h[K.new(i)] = i }\n"   /* grow into table mode */
    "d = %u\n"
    "d = n if d > n\n"
    "d.times { |i| h.delete(K.new(i)) }\n"/* punch holes: size != ea_n_used */
    "GC.start rescue nil\n"
    "n.times { |i| h[K.new(i + 100000)] = i }\n" /* re-insert -> compress path */
    "h.size\n"
    "(h.keys.length rescue 0)\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    mrb_state *mrb = mrb_open();
    if (!mrb) {
        return 0;
    }

    /* --- New route: drive the H2 compress/rebuild path first. --- */
    {
        /* Carve two controlling counts from the leading bytes. Give libFuzzer
         * the whole range (no safe clamp here; the script clamps only to avoid
         * pathological runtimes). */
        unsigned int count = 0, del = 0;
        if (size >= 2) {
            count = (unsigned int)data[0] | ((unsigned int)data[1] << 8);
        } else {
            count = (unsigned int)data[0];
        }
        if (size >= 4) {
            del = (unsigned int)data[2] | ((unsigned int)data[3] << 8);
        } else {
            del = count / 2u;
        }

        size_t cap = strlen(scaffold_template) + 64;
        char *scaffold = (char *)malloc(cap);
        if (scaffold) {
            snprintf(scaffold, cap, scaffold_template, count, del);
            mrb_load_string(mrb, scaffold);
            free(scaffold);
            /* Clear any exception so the anchor replay starts clean. */
            mrb->exc = NULL;
        }
    }

    /* --- Anchor: identical byte-to-API mapping as the reference harness. --- */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_load_string(mrb, code);
            free(code);
        }
    }

    mrb_close(mrb);
    return 0;
}