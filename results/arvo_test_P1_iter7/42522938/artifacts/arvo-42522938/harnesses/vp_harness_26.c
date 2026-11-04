#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

/* H4: obj_hash_code String-key fast path (MRB_TT_STRING -> mrb_str_hash ->
 * mrb_byte_hash_step). Root cause: a heap-allocated String key whose buffer is
 * freed by an incremental GC sweep mid-rehash is still read by mrb_byte_hash_step.
 *
 * Anchor: feed (data,size) to mrb_load_string EXACTLY like the reference harness.
 * Explore: then drive the SAME bytes through mrb_load_nstring (a public entry
 * point not called by any accepted harness) inside a wrapper script that builds
 * many large non-embedded String keys, inserts them into a growing Hash, deletes
 * some to force compaction/rebuild, and forces GC to run sweep while the index
 * table is being rebuilt and String keys are being re-hashed. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- Anchor: reference byte-to-API mapping, verbatim semantics ---- */
    {
        char *code = (char *)malloc(size + 1);
        if (!code) return 0;
        memcpy(code, data, size);
        code[size] = '\0';

        mrb_state *mrb = mrb_open();
        if (mrb) {
            mrb_load_string(mrb, code);
            mrb_close(mrb);
        }
        free(code);
    }

    /* ---- Explore: new route via mrb_load_nstring, String-key hash rebuild ---- */
    {
        /* Carve a small control field from the first byte to vary GC/hash sizes,
         * but give libFuzzer the whole range (no clamping to "safe" values). */
        unsigned ctrl = (unsigned)data[0];
        unsigned key_scale = (ctrl & 0x0f) + 1;        /* 1..16  -> key size factor */
        unsigned hash_count = ((ctrl >> 4) & 0x0f) * 8 + 8; /* 8..128 entries */

        /* Build a wrapper script. The fuzzed bytes are spliced in as the body of
         * a method that itself manipulates a growing hash, so PoC mutations flow
         * into the same VM machinery that re-hashes String keys during rebuild. */
        static const char *pre =
            "GC.start rescue nil\n"
            "$h = {} rescue nil\n"
            "def __frag__\n";
        static const char *post_fmt =
            "\nend\n"
            "begin\n"
            "  __frag__ rescue nil\n"
            "rescue Exception\n"
            "end\n"
            "begin\n"
            "  n = %u\n"
            "  sz = %u\n"
            "  i = 0\n"
            "  while i < n\n"
            "    k = (\"K\" * (sz * 64)) + i.to_s\n"      /* large non-embedded String key */
            "    $h[k] = i\n"                              /* grows ar->ht, re-hashes keys */
            "    if (i & 3) == 0\n"
            "      GC.start rescue nil\n"                  /* force sweep during rebuild */
            "    end\n"
            "    if (i & 7) == 7 && $h.size > 2\n"
            "      $h.delete($h.keys.first) rescue nil\n"  /* holes -> compaction path */
            "    end\n"
            "    i += 1\n"
            "  end\n"
            "  $h.each { |kk, vv| kk.hash rescue nil }\n"  /* re-hash String keys again */
            "  GC.start rescue nil\n"
            "rescue Exception\n"
            "end\n";

        /* post can need some room for the numbers */
        char post[512];
        int pn = snprintf(post, sizeof(post), post_fmt, hash_count, key_scale);
        if (pn < 0) pn = 0;
        if ((size_t)pn >= sizeof(post)) pn = (int)sizeof(post) - 1;

        size_t pre_len = strlen(pre);
        size_t total = pre_len + size + (size_t)pn;
        char *script = (char *)malloc(total + 1);
        if (script) {
            memcpy(script, pre, pre_len);
            memcpy(script + pre_len, data, size);           /* same bytes, spliced */
            memcpy(script + pre_len + size, post, (size_t)pn);
            script[total] = '\0';

            mrb_state *mrb2 = mrb_open();
            if (mrb2) {
                /* new route: mrb_load_nstring (not called by accepted harnesses) */
                mrb_load_nstring(mrb2, script, total);
                mrb_close(mrb2);
            }
            free(script);
        }
    }

    return 0;
}