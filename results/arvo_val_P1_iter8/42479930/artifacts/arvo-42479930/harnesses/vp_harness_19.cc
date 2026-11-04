#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-strbuf.h"
}

/*
 * H7 route: parse_string -> unterminated chunk array, but reached and then
 * CONSUMED by template application (lwan_tpl_apply*) rather than only by the
 * compile-time post_process_template. The apply path walks the compiled chunk
 * program until ACTION_LAST; if post_process_template rewrote cd->chunk to a
 * position at/past the array end, or if a chunk program lacks a sentinel, the
 * consumer dereferences out of bounds along a DIFFERENT path than the one the
 * accepted harnesses walked.
 *
 * We also open a genuinely different public entry point by using the
 * lwan_strbuf API as the output sink for application, and we drive the same
 * fuzzed bytes through lwan_tpl_apply_with_buffer which no accepted harness
 * calls.
 */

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
    if (size == 0)
        return 0;

    /* Carve: first byte selects compile-flag mode, rest is the template text.
     * The template text (fuzzer owns it, including the PoC) is what reaches
     * parse_string. We deliberately give the whole range to the flag chooser
     * so both CONST and non-CONST template ownership paths are explored. */
    uint8_t mode = data[0];
    const uint8_t *text = data + 1;
    size_t text_len = size - 1;

    char *copy = (char *)malloc(text_len + 1);
    if (!copy)
        return 0;
    memcpy(copy, text, text_len);
    copy[text_len] = '\0';

    struct lwan_tpl *tpl = NULL;

    /* Two distinct public compile entry points, selected by carved byte.
     * lwan_tpl_compile_string uses default flags (non-const template
     * ownership), a path the accepted set reaches but which here feeds
     * directly into the application consumer below. */
    if (mode & 1) {
        tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                           LWAN_TPL_FLAG_CONST_TEMPLATE);
    } else {
        tpl = lwan_tpl_compile_string(copy, file_list_desc);
    }

    free(copy);

    if (!tpl)
        return 0;

    /* NEW ROUTE: drive the compiled chunk program through APPLICATION, not
     * just compile. The application walker consumes chunks up to ACTION_LAST
     * and follows cd->chunk pointers written by post_process_template. This
     * exercises the same unterminated-array / dangling-cd->chunk root cause
     * from the consumer side, a path not walked by any accepted harness. */
    struct file_list binding = {};
    binding.full_path = "fp";
    binding.rel_path = "rp";
    binding.readme = "rm";
    binding.file_list.generator = directory_list_generator;
    binding.file_list.icon = "ic";
    binding.file_list.icon_alt = "ia";
    binding.file_list.name = "nm";
    binding.file_list.type = "ty";
    binding.file_list.size = 0;
    binding.file_list.unit = "un";
    binding.file_list.zebra_class = "zc";

    struct lwan_strbuf *out = lwan_strbuf_new();
    if (out) {
        /* lwan_tpl_apply_with_buffer walks the compiled program into the
         * strbuf. If any chunk list is unterminated or holds a cd->chunk
         * past the array end, the walk reads OOB here instead of at compile
         * time -- a different innermost frame for the same root cause. */
        lwan_tpl_apply_with_buffer(tpl, out, &binding);
        lwan_strbuf_free(out);
    }

    lwan_tpl_free(tpl);

    return 1;
}