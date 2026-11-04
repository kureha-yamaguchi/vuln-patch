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

extern "C" int directory_list_generator(struct coro *, void *)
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
 * Root cause under study: post_process_template() walks the chunk array that
 * was built by emit_chunk()/parser_identifier() during parse_string().  When
 * it meets an ACTION_IF_VARIABLE_NOT_EMPTY (produced by a "{{var?}}" opener)
 * it marches chunk++ looking for the matching ACTION_END_IF_VARIABLE_NOT_EMPTY
 * whose ->data equals the opener's ->data.  The PoC
 *
 *     {{rel_path?}}{{/rel_path}}
 *
 * produces an opener but the closer's ->data never matches (or the array ends),
 * so the inner loop walks past the end of the heap-allocated chunk array ->
 * READ of size 4 at post_process_template.  The sibling space is: any OTHER
 * template that makes the opener/closer pairing in post_process_template walk
 * off the array, or mismatch the start_iter/end_iter pairing the same way.
 *
 * ANCHOR: feed (data,size) as a NUL-terminated template string exactly like the
 * reference harness, through the public lwan_tpl_compile_string_full().
 *
 * EXPLORE: also drive the same parsed state through the sibling public entry
 * point lwan_tpl_compile_string() (default flags, no CONST_TEMPLATE), which
 * takes a DIFFERENT free/ownership path through parser_shutdown ->
 * post_process_template -> free_chunk_array.  And add a metamorphic oracle:
 * compiling the same string twice, or compiling a string that only differs by
 * a trailing byte, must agree on acceptance.
 */

static struct lwan_tpl *compile_full(const char *s)
{
    return lwan_tpl_compile_string_full(s, file_list_desc,
                                        LWAN_TPL_FLAG_CONST_TEMPLATE);
}

static struct lwan_tpl *compile_default(const char *s)
{
    return lwan_tpl_compile_string(s, file_list_desc);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32768)
        return 0;

    /* Carve a NUL-terminated copy of the whole payload (anchor mapping). */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ---- Anchor path: the exact bytes-to-API mapping of the reference. ---- */
    struct lwan_tpl *tpl_full_a = compile_full(copy);

    /* Idempotence oracle: compiling identical input twice must agree on
     * acceptance.  A fix that leaves post_process_template in a partially
     * mutated / corrupted state would surface as a disagreement here. */
    struct lwan_tpl *tpl_full_b = compile_full(copy);
    if ((tpl_full_a == nullptr) != (tpl_full_b == nullptr)) {
        fprintf(stderr,
                "[oracle:compile-determinism] identical template string "
                "gave differing accept/reject across two compilations\n");
        std::abort();
    }

    /* ---- Sibling entry point: default flags path through the same region. ----
     * lwan_tpl_compile_string() drives parse_string -> parser_shutdown ->
     * post_process_template with a different ownership/flags regime, so the
     * same off-by-one chunk walk is exercised on a non-CONST chunk array. */
    struct lwan_tpl *tpl_default = compile_default(copy);

    /* Cross-mode oracle: the structural validity of a template (does the
     * opener/closer pairing resolve?) is independent of the CONST flag, so
     * CONST and non-CONST compilation must agree on acceptance.  Disagreement
     * means post_process_template treated the same chunk array differently
     * depending only on a free-strategy flag. */
    if ((tpl_full_a == nullptr) != (tpl_default == nullptr)) {
        fprintf(stderr,
                "[oracle:flag-independence] CONST vs non-CONST compilation "
                "disagreed on whether the template is valid\n");
        std::abort();
    }

    if (tpl_full_a)
        lwan_tpl_free(tpl_full_a);
    if (tpl_full_b)
        lwan_tpl_free(tpl_full_b);
    if (tpl_default)
        lwan_tpl_free(tpl_default);

    free(copy);
    return 0;
}