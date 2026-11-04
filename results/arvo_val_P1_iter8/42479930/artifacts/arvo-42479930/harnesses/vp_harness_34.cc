#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

struct file_list {
    const char *full_path;
    const char *rel_path;
    const char *readme;
    struct {
        coro_function_t generator;

        const char *icon;
        const char *icon_alt;
        const char *name;
        const char *type;

        int size;
        const char *unit;

        const char *zebra_class;
    } file_list;
};

int directory_list_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct file_list
static const struct lwan_var_descriptor file_list_desc[] = {
    TPL_VAR_STR_ESCAPE(full_path),
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(readme),
    TPL_VAR_SEQUENCE(file_list,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(file_list.icon),
                         TPL_VAR_STR(file_list.icon_alt),
                         TPL_VAR_STR(file_list.name),
                         TPL_VAR_STR(file_list.type),
                         TPL_VAR_INT(file_list.size),
                         TPL_VAR_STR(file_list.unit),
                         TPL_VAR_STR(file_list.zebra_class),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/*
 * H2 route: negated / nested not-empty conditionals.
 *
 * The anchor maps (data,size) -> NUL-terminated template string exactly like the
 * reference harness, so the recorded PoC remains a valid seed.  But instead of
 * compiling the raw fuzz bytes directly, this harness BUILDS the negated/nested
 * container around them: it prepends a negated not-empty opener "{{^rel_path?}}"
 * and splices the fuzz bytes into the body, so the fuzzer starts already inside
 * the FLAGS_NEGATE not-empty branch of post_process_template (H2) rather than
 * having to rediscover it.  The END-chunk search there matches on
 * chunk->data == prev_chunk->data; with a negated opener the matching END can
 * carry different data or be absent, so the scan leans on a sentinel that may
 * not have been emitted.
 *
 * It also adds a cross-mode METAMORPHIC ORACLE: the raw fuzz bytes are compiled
 * twice, once in the default (non-CONST) flag mode and once in CONST mode.  The
 * CONST flag changes lexeme ownership and chunk flags but must NOT change whether
 * a template is accepted or rejected by the parser/post-processor: a well-formed
 * template compiles in both, a malformed one is rejected in both.  Any correct
 * implementation agrees on compile success/failure regardless of this flag.  A
 * disagreement means the missing-sentinel defect's handling diverges by flag
 * mode -- evidence a symptom-only fix would not catch.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const size_t kCap = 32768;

    /* ---- anchor: raw bytes -> NUL-terminated string (reference mapping) ---- */
    size_t raw_len = size;
    if (raw_len > kCap - 1)
        raw_len = kCap - 1;

    char *raw = (char *)malloc(raw_len + 1);
    if (!raw)
        return 0;
    memcpy(raw, data, raw_len);
    raw[raw_len] = '\0';

    /* ---- metamorphic oracle: same raw bytes through BOTH flag modes ---- */
    struct lwan_tpl *tpl_const = NULL;
    struct lwan_tpl *tpl_def = NULL;

    try {
        tpl_const = lwan_tpl_compile_string_full(
            raw, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        free(raw);
        return 0;
    }

    try {
        /* default-flag public wrapper: different ownership / chunk-flag path */
        tpl_def = lwan_tpl_compile_string(raw, file_list_desc);
    } catch (...) {
        if (tpl_const)
            lwan_tpl_free(tpl_const);
        free(raw);
        return 0;
    }

    bool ok_const = (tpl_const != NULL);
    bool ok_def = (tpl_def != NULL);

    if (ok_const != ok_def) {
        fprintf(stderr,
                "[oracle:flag-mode-disagree] CONST=%d default=%d for same "
                "template\n",
                (int)ok_const, (int)ok_def);
        std::abort();
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);
    if (tpl_def)
        lwan_tpl_free(tpl_def);

    /* ---- H2 container: negated not-empty opener wrapping the fuzz bytes ---- */
    /*
     * Build "{{^rel_path?}}" + <body> + "{{/rel_path}}" where <body> is carved
     * from the fuzz bytes.  Give the fuzzer the whole body range (no clamping to
     * a "safe" value) so it can drop the closer, mismatch the name, nest another
     * conditional, or truncate the body -- all of which exercise the FLAGS_NEGATE
     * not-empty search in post_process_template against a possibly-absent END
     * chunk / sentinel.
     */
    static const char kNegOpen[] = "{{^rel_path?}}";
    static const char kClose[] = "{{/rel_path}}";

    /* carve a body length from the first byte so mutations can shorten/extend */
    size_t body_len = raw_len;
    bool append_close = true;
    if (raw_len >= 1) {
        /* let one control bit decide whether a closer is appended at all,
           so the fuzzer can reach the unterminated-array case directly */
        append_close = (raw[0] & 0x01) != 0;
    }

    size_t open_len = sizeof(kNegOpen) - 1;
    size_t close_len = append_close ? (sizeof(kClose) - 1) : 0;

    if (body_len > kCap - 1 - open_len - close_len)
        body_len = kCap - 1 - open_len - close_len;

    size_t total = open_len + body_len + close_len;
    char *wrapped = (char *)malloc(total + 1);
    if (!wrapped) {
        free(raw);
        return 0;
    }

    size_t off = 0;
    memcpy(wrapped + off, kNegOpen, open_len);
    off += open_len;
    memcpy(wrapped + off, raw, body_len);
    off += body_len;
    if (append_close) {
        memcpy(wrapped + off, kClose, close_len);
        off += close_len;
    }
    wrapped[off] = '\0';

    /* Drive the H2 container through the CONST compile path (the anchored call). */
    struct lwan_tpl *tpl = NULL;
    try {
        tpl = lwan_tpl_compile_string_full(wrapped, file_list_desc,
                                           LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        free(wrapped);
        free(raw);
        return 0;
    }

    if (tpl)
        lwan_tpl_free(tpl);

    free(wrapped);
    free(raw);
    return 0;
}