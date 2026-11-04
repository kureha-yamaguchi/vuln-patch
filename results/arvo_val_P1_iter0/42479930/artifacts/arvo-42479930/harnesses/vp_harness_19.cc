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
 * The original crash is a heap-buffer-overflow READ in post_process_template.
 * Root cause: the per-chunk scan walks forward from an
 * ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER chunk looking for a matching
 * END chunk, and dereferences chunk->action/chunk->data as it goes. If the
 * matching-END invariant that the parser is supposed to guarantee is violated
 * (unbalanced nesting / open negation / open iteration), the forward scan can
 * read past the end of the chunk array that lwan_array_append_heap sized.
 *
 * The already-covered path reaches this via lwan_tpl_compile_string_full with
 * LWAN_TPL_FLAG_CONST_TEMPLATE. To add evidence we drive the SAME input shape
 * through a DIFFERENT public entry point / mode:
 *
 *   1) lwan_tpl_compile_string (the no-flags wrapper, distinct route-in)
 *   2) the same bytes with distinct flags (non-const template) so the chunk
 *      post-processing takes a different flag path
 *
 * and we add a metamorphic oracle: compiling the SAME well-formed template
 * twice (idempotence of "does it compile?") must agree. If one compile
 * succeeds and an identical one fails, that is an implementation-state leak
 * the sanitizer would never flag.
 */

static struct lwan_tpl *compile_mode(const char *str, int mode)
{
    switch (mode & 1) {
    case 0:
        /* route-in via the thin public wrapper lwan_tpl_compile_string */
        return lwan_tpl_compile_string(str, file_list_desc);
    default:
        /* non-const flag path through the full compiler */
        return lwan_tpl_compile_string_full(str, file_list_desc,
                                            (enum lwan_tpl_flag)0);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* First byte selects which entry-point/mode to drive the payload through,
     * so PoC mutations explore distinct stacks into the touched region.
     * The remaining bytes are the template string, mapped the same way the
     * reference harness maps them (raw bytes, NUL-terminated copy). */
    int mode = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    char *str = (char *)malloc(payload_len + 1);
    if (!str)
        return 0;
    if (payload_len)
        memcpy(str, payload, payload_len);
    str[payload_len] = '\0';

    /* Drive the fuzzed bytes into post_process_template via the chosen
     * alternate entry point. */
    struct lwan_tpl *tpl = compile_mode(str, mode);

    if (tpl) {
        /* Idempotence oracle: a template that compiles cleanly once must
         * compile cleanly again. The compiler keeps no caller-visible global
         * state, so two identical compiles of the same string must agree on
         * success/failure. A disagreement reveals cross-compile state
         * corruption that no sanitizer reports. */
        struct lwan_tpl *tpl2 = compile_mode(str, mode);
        if (!tpl2) {
            fprintf(stderr,
                    "[oracle:compile_idempotence] identical template compiled "
                    "once but failed on re-compile\n");
            std::abort();
        }
        lwan_tpl_free(tpl2);
        lwan_tpl_free(tpl);
    } else {
        /* Negative idempotence: a rejected template must stay rejected. */
        struct lwan_tpl *tpl2 = compile_mode(str, mode);
        if (tpl2) {
            fprintf(stderr,
                    "[oracle:compile_idempotence] identical template failed "
                    "once but succeeded on re-compile\n");
            std::abort();
        }
    }

    free(str);
    return 0;
}