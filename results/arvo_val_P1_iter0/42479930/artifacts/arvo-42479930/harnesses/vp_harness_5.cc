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
 * Root cause: post_process_template walks the chunk array looking for the
 * matching END chunk of an IF_VARIABLE_NOT_EMPTY / START_ITER opening chunk.
 * The inner loop advances `chunk++` without any bound on the array, trusting
 * that a terminating chunk with matching `data`/index exists before running
 * off the heap allocation grown by emit_chunk via lwan_array_append_heap.
 * When the template nesting is malformed in a way the parser accepted but
 * whose END markers do not line up, the loop reads past the ACTION_LAST
 * sentinel -> heap-buffer-overflow READ.
 *
 * Anchor: feed (data,size) to lwan_tpl_compile_string_full exactly like the
 * reference harness, keeping the PoC byte mapping intact.
 *
 * Explore: also drive the same parsed input through the sibling public entry
 * lwan_tpl_compile_string (which calls compile_string_full with different
 * flags -> non-CONST template path, different chunk flag handling in
 * post_process_template / free_chunk), and add a metamorphic oracle: both
 * entry points must agree on whether a given template compiles.
 */

static struct lwan_tpl *compile_full(const char *s)
{
    return lwan_tpl_compile_string_full(s, file_list_desc,
                                        LWAN_TPL_FLAG_CONST_TEMPLATE);
}

static struct lwan_tpl *compile_plain(const char *s)
{
    return lwan_tpl_compile_string(s, file_list_desc);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Anchor path: the exact bytes-to-API mapping of the reference harness,
       but through the CONST_TEMPLATE flag path that originally crashed. */
    struct lwan_tpl *tpl_full = compile_full(copy);

    /* Sibling entry point: lwan_tpl_compile_string -> compile_string_full with
       flags==0, exercising post_process_template with FLAGS_NO_FREE still set
       on chunks (different branch of the chunk flag clearing, different
       free_chunk behaviour during teardown). */
    struct lwan_tpl *tpl_plain = compile_plain(copy);

    /* Metamorphic oracle: the two public entry points differ only in the
       default flags argument. For any correct implementation, whether a
       template is syntactically well-formed enough to COMPILE must not depend
       on that flag -- post_process_template's structural validation (matching
       END markers) is flag-independent. If one succeeds and the other fails,
       the structural walk behaved inconsistently, which signals the same
       root-cause boundary confusion. */
    bool ok_full = (tpl_full != nullptr);
    bool ok_plain = (tpl_plain != nullptr);
    if (ok_full != ok_plain) {
        fprintf(stderr,
                "[oracle:compile-consistency] compile_string_full=%d "
                "compile_string=%d disagree on same template\n",
                (int)ok_full, (int)ok_plain);
        std::abort();
    }

    if (tpl_full)
        lwan_tpl_free(tpl_full);
    if (tpl_plain)
        lwan_tpl_free(tpl_plain);

    /* Re-entrant use: compile a second time to shake out any state that the
       first post_process_template / teardown left dangling. */
    struct lwan_tpl *tpl_again = compile_full(copy);
    if (tpl_again)
        lwan_tpl_free(tpl_again);

    free(copy);
    return 0;
}