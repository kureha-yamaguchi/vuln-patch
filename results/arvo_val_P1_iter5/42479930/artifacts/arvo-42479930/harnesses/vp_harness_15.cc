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
 * Scan a NUL-terminated template string and decide whether its block tags
 * ({{#x}}/{{/x}}, {{^x}}/{{/x}}, {{x?}}/{{/x}}) are balanced, i.e. whether a
 * correct parser could legitimately reach ACTION_LAST with an empty stack.
 *
 * This is a conservative, parser-independent check: it returns true only when
 * it is certain the template contains at least one unmatched OPENING block tag
 * that is never closed before EOF. For such templates a correct compiler MUST
 * fail (parser_shutdown reports "EOF while looking for matching {{/...}}"),
 * never succeed. If lwan_tpl_compile_string_full returns a non-NULL template
 * for one of these, the unbounded scan in post_process_template silently read
 * past the chunk array and happened to land in allocator slack -- the same
 * root cause as the reported heap-buffer-overflow, just without an ASan hit.
 */
static bool has_unterminated_open_block(const char *s)
{
    long depth = 0;
    const char *p = s;

    while (*p) {
        if (p[0] == '{' && p[1] == '{') {
            const char *inner = p + 2;
            /* find closing }} */
            const char *end = inner;
            while (end[0] && !(end[0] == '}' && end[1] == '}'))
                end++;
            if (!end[0])
                break; /* unterminated tag -- parser will reject, don't assert */

            char first = inner[0];
            /* last char of the tag body, just before }} */
            char last = (end > inner) ? end[-1] : 0;

            bool is_open =
                (first == '#' || first == '^');
            bool is_close = (first == '/');
            bool is_var_not_empty = (last == '?' && first != '/');

            if (is_open || is_var_not_empty) {
                depth++;
            } else if (is_close) {
                if (depth > 0)
                    depth--;
                /* if depth already 0, stray close -- parser rejects, ignore */
            }

            p = end + 2;
        } else {
            p++;
        }
    }

    return depth > 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];

    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /*
     * ANCHOR: feed the PoC bytes to the real API exactly as the reference
     * harness does -- same buffer construction, same flags, no re-encoding.
     * This reproduces the known path when the PoC (or its mutations) drive it
     * off the end of the chunk array in post_process_template.
     */
    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);

    /*
     * ORACLE (win condition #3): a correct compiler must FAIL on any template
     * that still has an open block at EOF -- parser_shutdown's stack-not-empty
     * branch is supposed to catch exactly this. If compilation SUCCEEDED for an
     * unterminated-open-block template, post_process_template over-scanned past
     * the chunk array without being caught by ASan (landed in slack): the same
     * missing-ACTION_LAST-sentinel root cause, manifested silently. A fix that
     * merely suppresses the ASan symptom without restoring the sentinel/stack
     * invariant would still trip this.
     */
    if (tpl && has_unterminated_open_block(copy)) {
        fprintf(stderr,
                "[oracle:unterminated-block-compiled] compile succeeded on a "
                "template with an unmatched opening block tag; "
                "parser_shutdown/post_process_template did not enforce the "
                "EOF-with-open-block invariant\n");
        std::abort();
    }

    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}