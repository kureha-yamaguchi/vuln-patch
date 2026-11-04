#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/*
 * Root cause under study:
 *   post_process_template() walks parser->chunks looking for a matching
 *   ACTION_END_* chunk for every ACTION_IF_VARIABLE_NOT_EMPTY /
 *   ACTION_START_ITER chunk.  The inner `for (;; chunk++)` loop assumes the
 *   matching end chunk always exists *before* the chunk array ends.  When a
 *   template opens a section ({{var?}} / {{#var}}) and closes it with a
 *   MISMATCHED tag (e.g. {{/other}}), the matching-data check never succeeds,
 *   chunk++ runs off the end of the heap-allocated chunk array, and the read
 *   of chunk->action overflows.  (ACTION_LAST is supposed to terminate the
 *   scan, but the "data ==" / "prev_index == start_index" guard can be
 *   satisfied too late or never for malformed nesting.)
 *
 * The already-covered harness drives the PoC through
 * lwan_tpl_compile_string_full(LWAN_TPL_FLAG_CONST_TEMPLATE) and re-finds the
 * recorded overflow.  To add NEW evidence this harness instead:
 *
 *   1) Routes the SAME byte-shaped input through the sibling public entry
 *      point lwan_tpl_compile_string() (no CONST flag), giving a different
 *      path/flag combination into parse_string -> parser_shutdown ->
 *      post_process_template.  Different FLAGS_CONST_TEMPLATE handling changes
 *      chunk->flags/FLAGS_NO_FREE bookkeeping that post_process_template
 *      touches, so the stack and the memory state differ from the covered run.
 *
 *   2) On every template that DID compile, adds a metamorphic / structural
 *      oracle that no sanitizer performs: compiling the same string twice must
 *      produce two independently-valid, non-aliasing templates, and the two
 *      public entry points must AGREE on whether a given template is
 *      acceptable.  A fix that merely suppresses the overflow symptom (e.g. by
 *      bailing out of post_process_template early) would make these two views
 *      disagree -- that disagreement is caught here.
 */

/* Mirror the reference harness's descriptor table so the PoC stays valid. */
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

static int directory_list_generator(struct coro *, void *)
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32767)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw input, no re-encoding, no length prefix. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Entry point A: the non-CONST public wrapper.  This is a DIFFERENT route
     * into the same region than the covered harness (which uses the _full form
     * with LWAN_TPL_FLAG_CONST_TEMPLATE).  Reaching post_process_template here
     * exercises the FLAGS_NO_FREE / non-const chunk-data path. */
    struct lwan_tpl *tpl_a =
        lwan_tpl_compile_string(copy, file_list_desc);

    /* Entry point B: the _full form WITHOUT the const flag, a third flag
     * combination through the same shutdown/post-process path. */
    struct lwan_tpl *tpl_b =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     static_cast<enum lwan_tpl_flag>(0));

    /* Oracle: both public entry points parse the identical string with
     * equivalent flags; a correct implementation must agree on acceptance.
     * If one accepts and the other rejects, the compiler's notion of a valid
     * template is inconsistent -- a logic divergence no sanitizer would flag,
     * and exactly the kind of state a symptom-only fix could introduce. */
    if ((tpl_a != nullptr) != (tpl_b != nullptr)) {
        fprintf(stderr,
                "[oracle:entrypoint-disagree] lwan_tpl_compile_string=%p "
                "lwan_tpl_compile_string_full=%p for identical template\n",
                static_cast<void *>(tpl_a), static_cast<void *>(tpl_b));
        std::abort();
    }

    /* Oracle: two successful compiles of the same bytes must yield two
     * distinct, non-aliasing template objects.  Equal pointers would mean the
     * region returned shared/freed state (a use-after-free / aliasing bug the
     * free_chunk_array error path can produce) that ASan might miss when the
     * reuse happens inside the same allocation bucket. */
    if (tpl_a && tpl_b && tpl_a == tpl_b) {
        fprintf(stderr,
                "[oracle:alias] two compiles of identical template returned "
                "the same object %p\n",
                static_cast<void *>(tpl_a));
        std::abort();
    }

    if (tpl_a)
        lwan_tpl_free(tpl_a);
    if (tpl_b)
        lwan_tpl_free(tpl_b);

    free(copy);
    return 0;
}