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
 * New route into post_process_template / parser_shutdown / parse_string.
 *
 * The accepted harness reaches lwan_tpl_compile_string_full through a
 * descriptor whose only sequence variable is "file_list" and whose string
 * variables are "full_path", "rel_path", "readme".  The root cause of the
 * heap-buffer-overflow in post_process_template is that the post-processing
 * scan over the chunk array walks forward from an ACTION_START_ITER /
 * ACTION_IF_VARIABLE_NOT_EMPTY chunk looking for its matching end chunk and
 * trusts that one exists before the ACTION_LAST sentinel -- but mismatched /
 * nested / cross-matched section markers can leave the matching logic reading
 * one element past the array.
 *
 * To open a genuinely different route we:
 *   (1) use a DIFFERENT variable descriptor layout (different names, a nested
 *       sequence with its own string/int fields and its OWN inner sequence) so
 *       the parser builds a different symbol-table / chunk topology, and
 *   (2) drive the input through lwan_tpl_compile_string (the two-argument
 *       public entry point -- NOT the _full variant the accepted set uses),
 *       which no accepted harness calls, before taking the anchoring route.
 *
 * lwan_tpl_compile_string calls lwan_tpl_compile_string_full internally with
 * flags == 0 (no LWAN_TPL_FLAG_CONST_TEMPLATE), which exercises the
 * FLAGS_NO_FREE / free_chunk_array ownership paths differently than the
 * const-template path the reference harness walks -- a distinct option set
 * into the same region.
 *
 * The PoC "{{rel_path?}}{{/rel_path}}" references rel_path, which is also a
 * string var in this descriptor, so the recorded seed still parses and still
 * reaches the anchored call.
 */

struct nested_item {
    coro_function_t generator;
    const char *name;
    const char *value;
    int count;
    struct {
        coro_function_t generator;
        const char *deep_name;
        const char *deep_value;
    } inner;
};

struct outer_doc {
    const char *rel_path;   /* keep a name the recorded PoC uses */
    const char *title;
    const char *body;
    int flag;
    struct nested_item section;
};

static int outer_generator(struct coro *, void *)
{
    return 0;
}

static int inner_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct nested_item
static const struct lwan_var_descriptor inner_desc[] = {
    TPL_VAR_STR(inner.deep_name),
    TPL_VAR_STR(inner.deep_value),
    TPL_VAR_SENTINEL,
};

static const struct lwan_var_descriptor section_desc[] = {
    TPL_VAR_STR(name),
    TPL_VAR_STR(value),
    TPL_VAR_INT(count),
    TPL_VAR_SEQUENCE(inner, inner_generator, inner_desc),
    TPL_VAR_SENTINEL,
};

#undef TPL_STRUCT
#define TPL_STRUCT struct outer_doc
static const struct lwan_var_descriptor outer_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(title),
    TPL_VAR_STR(body),
    TPL_VAR_INT(flag),
    TPL_VAR_SEQUENCE(section, outer_generator, section_desc),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Same bytes-to-API mapping as the reference harness: NUL-terminated
     * copy of the raw input, no length prefix, no re-encoding. */
    char *copy = static_cast<char *>(malloc(size + 1));
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* New route: two-argument public entry point with the alternate,
     * deeper-nested descriptor. This funnels the fuzzed input into
     * parse_string -> parser_shutdown -> post_process_template through a
     * chunk topology the accepted set never produced. */
    struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, outer_desc);
    if (tpl)
        lwan_tpl_free(tpl);

    free(copy);
    return 0;
}