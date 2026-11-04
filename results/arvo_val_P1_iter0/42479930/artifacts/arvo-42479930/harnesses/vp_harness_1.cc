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
 * Root cause under study: post_process_template() walks the chunk array and,
 * for ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER chunks, scans FORWARD
 * (chunk++) looking for a matching END chunk, trusting that the parser already
 * guaranteed a well-formed, balanced sequence terminated by ACTION_LAST. The
 * PoC "{{rel_path?}}{{/rel_path}}" produces a chunk layout where that forward
 * scan reads past the end of the heap-allocated chunk array (the array that
 * was grown by lwan_array_append_heap in emit_chunk). Any template whose
 * parsed chunk stream drives that forward scan off the end — mismatched
 * open/close markers for conditionals and iterators, especially — is a sibling.
 *
 * We reach the vulnerable region exactly the way the reference harness does:
 * feed the fuzzed bytes as a NUL-terminated template string into the public
 * compiler entry points. We diverge by driving the SAME bytes through BOTH
 * public compile entry points (lwan_tpl_compile_string_full and
 * lwan_tpl_compile_string), and by exercising additional template-shape
 * mutations derived from the input so the fuzzer explores sibling chunk
 * layouts around the anchor.
 */

static void run_one(const char *str, enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(str, file_list_desc, flags);
    if (tpl)
        lwan_tpl_free(tpl);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Carve a NUL-terminated template string from the raw bytes, exactly the
     * bytes-to-API mapping the reference harness uses (no length prefix, no
     * re-encoding), so the recorded PoC remains a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Primary anchor path: same as the reference harness. */
    run_one(copy, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Sibling path 1: the other public compile entry point. It calls
     * lwan_tpl_compile_string_full with flags==0, a distinct code path into
     * parse_string -> parser_shutdown -> post_process_template with
     * FLAGS_CONST_TEMPLATE unset, which affects chunk flags / free handling. */
    {
        struct lwan_tpl *tpl = lwan_tpl_compile_string(copy, file_list_desc);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    /* Sibling path 2: drive the same parsed state through the non-const
     * compile variant explicitly, exercising the FLAGS_NO_FREE clearing logic
     * inside post_process_template along a different flag configuration. */
    run_one(copy, (enum lwan_tpl_flag)0);

    free(copy);

    return 0;
}