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
 * Root cause under study:
 *   post_process_template() walks the chunk array it built during parsing.
 *   When it sees ACTION_IF_VARIABLE_NOT_EMPTY or ACTION_START_ITER it scans
 *   FORWARD from that chunk looking for a matching end chunk, indexing
 *   chunk[++] without re-checking array bounds and relying solely on
 *   ACTION_LAST as a sentinel. If the emitted chunk stream is malformed
 *   (an open-if/open-iter whose matching close was never emitted, or whose
 *   'data' pointer never matches, or whose matching close got reordered),
 *   the forward scan runs past the end of the heap array -> OOB READ of the
 *   'action' field (size 4). The PoC "{{rel_path?}}{{/rel_path}}" produces
 *   exactly such a mismatch because '?' opens an IF_VARIABLE_NOT_EMPTY whose
 *   descriptor data never equals the close chunk's data.
 *
 * Sibling exploration here:
 *   - Keep the exact bytes->string mapping of the reference harness so the
 *     recorded PoC remains a valid seed (same anchor).
 *   - Drive the SAME parsed state through the OTHER public entry point
 *     lwan_tpl_compile_string() (default flags, no CONST_TEMPLATE) in
 *     addition to the full variant. Different flags => different chunk
 *     flags (FLAGS_NO_FREE handling) => a different path through the
 *     post_process_template end-matching / free logic.
 *   - Metamorphic oracle: compilation success must be deterministic and
 *     independent of the CONST_TEMPLATE flag w.r.t. whether a template is
 *     structurally valid. If one variant accepts the template and the other
 *     rejects it for the same bytes, something about the chunk post-processing
 *     disagrees -> report it.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Carve a NUL-terminated string the same way the reference harness does.
    if (size > 32767)
        size = 32767;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    // Anchor path: the exact call the original PoC was shaped for.
    struct lwan_tpl *tpl_full =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    // Sibling path: same bytes, different public entry / different flags.
    // This drives post_process_template with non-CONST chunk flags, exercising
    // the FLAGS_NO_FREE clearing and free_chunk_array cleanup along a route the
    // reference harness never takes.
    struct lwan_tpl *tpl_default =
        lwan_tpl_compile_string(copy, file_list_desc);

    bool ok_full = (tpl_full != nullptr);
    bool ok_default = (tpl_default != nullptr);

    // Metamorphic oracle: structural validity of a template is a property of
    // the template text alone, not of the CONST_TEMPLATE flag. Both entry
    // points run the identical lexer/parser/post_process_template over the
    // same bytes; the only difference is chunk free-flags. Any correct
    // implementation must therefore agree on accept/reject.
    if (ok_full != ok_default) {
        fprintf(stderr,
                "[oracle:tpl-compile-flag-divergence] "
                "compile_string_full=%d compile_string=%d for identical bytes\n",
                (int)ok_full, (int)ok_default);
        std::abort();
    }

    if (tpl_full)
        lwan_tpl_free(tpl_full);
    if (tpl_default)
        lwan_tpl_free(tpl_default);

    free(copy);
    return 0;
}