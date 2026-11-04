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

/* A second, DIFFERENT descriptor table whose identifiers do NOT match the
 * primary one.  Driving the same template bytes through a mismatching
 * descriptor exercises parser_shutdown / post_process_template with
 * identifiers that never resolve to a matching close chunk (H5 / H2),
 * i.e. end-of-input states other than the recorded `?` case. */
struct alt_doc {
    const char *title;
    const char *body;
    struct {
        coro_function_t generator;
        const char *item;
        int count;
    } items;
};

extern "C" int alt_items_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct alt_doc
static const struct lwan_var_descriptor alt_doc_desc[] = {
    TPL_VAR_STR(title),
    TPL_VAR_STR(body),
    TPL_VAR_SEQUENCE(items,
                     alt_items_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.item),
                         TPL_VAR_INT(items.count),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

/* Empty descriptor: every identifier is unknown.  This forces parse_string
 * through parser_shutdown's error / EOF paths for any template containing
 * a variable or block tag, which is a distinct end-of-input state. */
static const struct lwan_var_descriptor empty_desc[] = {
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* --- ANCHOR: keep the reference harness byte-to-API mapping exactly. ---
     * The recorded PoC must still reach lwan_tpl_compile_string_full with the
     * same NUL-terminated copy and the primary descriptor + CONST flag. */
    static char copy[32768];
    size_t n = size;
    if (n > sizeof(copy) - 1)
        n = sizeof(copy) - 1;
    memcpy(copy, data, n);
    copy[n] = '\0';

    /* --- NEW ROUTE 1: drive the SAME bytes through the 2-arg public wrapper
     * lwan_tpl_compile_string() with a DIFFERENT descriptor table (alt_doc_desc)
     * BEFORE the anchored call.  This routes through parse_string /
     * parser_shutdown / post_process_template over identifiers that never match
     * the alternate descriptor's names — an end-of-input state distinct from the
     * PoC's own `?` match. */
    struct lwan_tpl *t_alt =
        lwan_tpl_compile_string(copy, alt_doc_desc);

    /* --- NEW ROUTE 2: same bytes against the empty descriptor, no CONST flag.
     * Every tag resolves to an unknown variable, driving a different shutdown
     * state and flag combination (FLAGS_NEGATE / FLAGS_QUOTE unmatched). */
    struct lwan_tpl *t_empty =
        lwan_tpl_compile_string_full(copy, empty_desc,
                                     (enum lwan_tpl_flag)0);

    /* --- METAMORPHIC ORACLE: determinism of compilation (no sanitizer checks
     * this).  Compile the same bytes with the same descriptor+flags twice; a
     * correct implementation must agree on success/failure.  A fix that makes
     * compilation non-deterministic (e.g. reading uninitialised slack after an
     * unterminated chunk array) would disagree here. */
    struct lwan_tpl *a =
        lwan_tpl_compile_string_full(copy, empty_desc,
                                     (enum lwan_tpl_flag)0);
    struct lwan_tpl *b =
        lwan_tpl_compile_string_full(copy, empty_desc,
                                     (enum lwan_tpl_flag)0);
    if ((a != nullptr) != (b != nullptr)) {
        fprintf(stderr,
                "[oracle:tpl-determinism] compile result differs for "
                "identical input (%p vs %p)\n", (void *)a, (void *)b);
        std::abort();
    }
    if (a)
        lwan_tpl_free(a);
    if (b)
        lwan_tpl_free(b);

    if (t_alt)
        lwan_tpl_free(t_alt);
    if (t_empty)
        lwan_tpl_free(t_empty);

    /* --- ANCHORED CALL LAST: reproduce the PoC path through the primary
     * descriptor + CONST flag, exactly as the reference harness does. */
    struct lwan_tpl *tpl =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (tpl)
        lwan_tpl_free(tpl);

    return tpl ? 1 : 0;
}