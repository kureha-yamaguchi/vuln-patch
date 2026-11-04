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
 * Count, in the raw template text, the number of opener tags that require a
 * matching {{/...}} closer:  {{#name}}, {{^name}}, {{name?}}  and the number
 * of closers {{/name}}.  This is a conservative textual pre-count used only to
 * drive an invariant: it is NOT a re-implementation of the parser, it just
 * tells us whether the template is *structurally* closable so we can assert
 * the library's contract.
 *
 * The parser's contract (parser_shutdown): if the open-tag stack is non-empty
 * at EOF it MUST report failure (return NULL from compile).  A fix for the
 * heap-buffer-overflow in post_process_template that merely suppresses the OOB
 * read but still returns a non-NULL template for an input whose block tags are
 * unbalanced violates that contract.  We detect "obviously unbalanced" inputs
 * textually and assert they never compile to a non-NULL template.
 */
static bool scan_tag_balance(const char *s, size_t len,
                             long *open_count, long *close_count)
{
    long opens = 0, closes = 0;
    size_t i = 0;

    while (i + 1 < len) {
        if (s[i] == '{' && s[i + 1] == '{') {
            size_t j = i + 2;
            /* find end "}}" */
            size_t start = j;
            while (j + 1 < len && !(s[j] == '}' && s[j + 1] == '}'))
                j++;
            if (j + 1 >= len) {
                /* unterminated tag: cannot reason safely, bail out */
                return false;
            }
            size_t inner_len = j - start;
            if (inner_len > 0) {
                char first = s[start];
                char last = s[j - 1];
                if (first == '/') {
                    closes++;
                } else if (first == '#' || first == '^') {
                    opens++;
                } else if (last == '?') {
                    opens++;
                }
                /* plain {{var}}, comments {{!...}}, partials {{>...}},
                   triple {{{...}}} are neutral for block balance */
            }
            i = j + 2;
            continue;
        }
        i++;
    }

    *open_count = opens;
    *close_count = closes;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* NUL-terminated copy of the fuzz bytes, exactly as the reference
     * harness constructs the template string. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ---- NEW ROUTE: default-flags public entry point ----
     * lwan_tpl_compile_string() uses default flags (NOT CONST_TEMPLATE),
     * which no accepted harness drives.  This exercises parse_string /
     * parser_shutdown / post_process_template with a different ownership
     * model for the lexeme-backed chunk data. */
    struct lwan_tpl *tpl_default = NULL;
    try {
        tpl_default = lwan_tpl_compile_string(copy, file_list_desc);
    } catch (...) {
        free(copy);
        return 0;
    }

    /* ---- ORACLE: contract check on the textual balance ----
     * If the block tags are textually balanced-closable but we observed the
     * known class of inputs, the library may still walk off the array; the
     * sanitizer catches that.  The metamorphic/oracle contribution here:
     * when there are MORE openers than closers (an unmatched {{/...}} is
     * missing), parser_shutdown's stack-not-empty check MUST force failure.
     * A non-NULL result for a strictly-unclosed template is a contract
     * violation that a symptom-only fix would leave in place. */
    long opens = 0, closes = 0;
    if (scan_tag_balance(copy, size, &opens, &closes)) {
        if (tpl_default != NULL && opens > closes) {
            fprintf(stderr,
                    "[oracle:unclosed-block-compiled] openers=%ld closers=%ld "
                    "but lwan_tpl_compile_string returned non-NULL; "
                    "parser_shutdown stack-not-empty contract violated\n",
                    opens, closes);
            std::abort();
        }
    }

    if (tpl_default)
        lwan_tpl_free(tpl_default);

    /* ---- ANCHOR: const-template path (keeps the PoC's bytes-to-API
     * mapping so the seeded PoC remains valid).  This is driven AFTER the
     * new route above, so on a fixed build the whole new route runs first. */
    struct lwan_tpl *tpl_const = NULL;
    try {
        tpl_const = lwan_tpl_compile_string_full(
            copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        free(copy);
        return 0;
    }

    /* Cross-mode oracle: compilation success must not depend on the
     * CONST_TEMPLATE flag.  If one mode accepts the template and the other
     * rejects it, the parser reached different terminating states for the
     * same text — an inconsistency that points at the unterminated-array
     * assumption rather than any legitimate flag semantics. */
    if ((tpl_const != NULL) != (tpl_default != NULL)) {
        fprintf(stderr,
                "[oracle:mode-disagreement] const=%p default=%p for identical "
                "template text; compile success must not depend on "
                "CONST_TEMPLATE flag\n",
                (void *)tpl_const, (void *)tpl_default);
        std::abort();
    }

    if (tpl_const)
        lwan_tpl_free(tpl_const);

    free(copy);
    return 0;
}