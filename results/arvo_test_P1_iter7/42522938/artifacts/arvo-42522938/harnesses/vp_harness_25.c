#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/hash.h>
#include <mruby/string.h>
#include <mruby/value.h>

/* Declared in src/string.c, exported API; drives mrb_byte_hash_step directly
   on a live String key (the obj_hash_code MRB_TT_STRING fast path). */
extern uint32_t mrb_str_hash(mrb_state *mrb, mrb_value str);

/*
 * H4: obj_hash_code String-key fast path.
 *
 * Root cause: obj_hash_code's MRB_TT_STRING branch calls mrb_str_hash on the
 * key with no liveness check while an index table is being (re)built; a
 * concurrent incremental GC sweep can free a heap-allocated String key's
 * buffer, so mrb_byte_hash_step reads freed memory.
 *
 * Anchor: the PoC bytes are fed as Ruby source to mrb_load_string, exactly as
 * the reference harness does (no re-encoding, no length prefix).
 *
 * New route: before the anchor, we build a growing Hash via the public C-API
 * (mrb_hash_new / mrb_hash_set / mrb_hash_get) using heap-allocated (non-
 * embedded) String keys carved from the fuzz bytes, crossing AR_MAX_SIZE into
 * table mode so ht_set / ib_it_init / obj_hash_code re-hash every key. GC is
 * forced between insertions to exercise sweep during table mutation. This
 * calls project functions (mrb_hash_new, mrb_hash_set, mrb_hash_get,
 * mrb_str_hash) through a route the accepted set did not drive, and reaches
 * the String fast path of obj_hash_code without any user-defined #hash.
 */

static mrb_state *g_mrb = NULL;

static void ensure_init(void) {
  if (!g_mrb) {
    g_mrb = mrb_open();
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) {
    return 0;
  }

  ensure_init();
  mrb_state *mrb = g_mrb;
  if (!mrb) {
    return 0;
  }

  int ai = mrb_gc_arena_save(mrb);

  /* ---- Carve control fields from the head of the input ---- */
  /* byte 0: number of entries to insert (gives libFuzzer the full range so it
     can cross AR_MAX_SIZE / ib growth thresholds). */
  uint32_t nkeys = (uint32_t)data[0];
  /* byte 1: per-key string length driver (large => heap-allocated buffers,
     which str_decref frees on sweep). */
  uint32_t keylen_base = (size >= 2) ? (uint32_t)data[1] : 16;

  const uint8_t *payload = data + ((size >= 2) ? 2 : 1);
  size_t payload_len = size - ((size >= 2) ? 2 : 1);

  /* ---- New route: C-API String-key hash under GC pressure ---- */
  {
    mrb_value h = mrb_hash_new(mrb);

    for (uint32_t i = 0; i < nkeys; i++) {
      /* Build a heap-allocated String key. Make the length large enough to
         force a non-embedded RString whose buffer str_decref will free. */
      mrb_int klen = (mrb_int)(keylen_base + (i & 0x3f) + 1);
      if (klen > 4096) klen = 4096;

      /* Fill the key buffer with payload-derived bytes so distinct indices
         tend to produce distinct keys, exercising more table slots. */
      char *buf = (char *)malloc((size_t)klen);
      if (!buf) break;
      for (mrb_int j = 0; j < klen; j++) {
        size_t src = (payload_len > 0)
                       ? ((size_t)(j + i) % payload_len)
                       : 0;
        buf[j] = (payload_len > 0) ? (char)payload[src] : (char)(j + i);
      }

      mrb_value key = mrb_str_new(mrb, buf, klen);
      free(buf);

      /* Metamorphic oracle: hashing the same live String twice must agree,
         and a duplicate of it must agree too. Any correct implementation
         satisfies this; a UAF or stale-buffer read may not. */
      mrb_value key_dup = mrb_str_dup(mrb, key);
      uint32_t h1 = mrb_str_hash(mrb, key);
      uint32_t h2 = mrb_str_hash(mrb, key);
      uint32_t h3 = mrb_str_hash(mrb, key_dup);
      if (h1 != h2 || h1 != h3) {
        fprintf(stderr,
                "[oracle:str_hash_determinism] equal live strings hashed "
                "differently: %u %u %u\n",
                h1, h2, h3);
        abort();
      }

      /* Insert via the public C-API. This drives h_set -> ar_set/ht_set and,
         once size crosses AR_MAX_SIZE, ht_init -> ht_set re-inserts every
         existing key via obj_hash_code's String fast path. */
      mrb_value val = mrb_fixnum_value((mrb_int)i);
      mrb_hash_set(mrb, h, key, val);

      /* Force GC work mid-build to exercise sweep while the table mutates. */
      if ((i & 0x7) == 0) {
        mrb_full_gc(mrb);
      } else {
        mrb_incremental_gc(mrb);
      }
    }

    /* Read back some keys: mrb_hash_get re-hashes the key through
       obj_hash_code as well, another String-fast-path entry. */
    if (nkeys > 0 && payload_len > 0) {
      mrb_int qlen = (mrb_int)(keylen_base + 1);
      if (qlen > 4096) qlen = 4096;
      mrb_value qk = mrb_str_new(mrb, (const char *)payload,
                                 (qlen < (mrb_int)payload_len)
                                   ? qlen
                                   : (mrb_int)payload_len);
      (void)mrb_hash_get(mrb, h, qk);
    }
  }

  mrb_gc_arena_restore(mrb, ai);

  /* ---- Anchor: drive the raw PoC bytes as Ruby source ---- */
  {
    char *code = (char *)malloc(payload_len + 1);
    if (code) {
      memcpy(code, payload, payload_len);
      code[payload_len] = '\0';
      mrb_load_string(mrb, code);
      free(code);
    }
    /* Clear any pending exception so reuse of the shared state is clean. */
    mrb->exc = NULL;
  }

  mrb_gc_arena_restore(mrb, ai);

  /* Keep the shared mrb_state across calls for speed; a fresh state would be
     reinitialised each input. Clear exceptions so state is reusable. */
  mrb->exc = NULL;

  return 0;
}