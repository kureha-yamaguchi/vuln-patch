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

/*
 * A deliberately different descriptor: only a single string variable, no
 * sequence.  This changes which ACTION_* chunks the parser emits for the same
 * template bytes, so the walk in post_process_template that pairs IF/ITER
 * chunks takes a different control path to the same root-cause over-read.
 */
struct simple_rec {
    const char *rel_path;
};
#undef TPL_STRUCT
#define TPL_STRUCT struct simple_rec
static const struct lwan_var_descriptor simple_desc[] = {
    TPL_VAR_STR(rel_path),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 32767)
        return 0;

    /* Carve one selector byte, keep the rest as the template payload so the
     * recorded PoC still maps onto a valid template string.  We bias the
     * default path so the seed (no selector consumed) still reaches the API
     * the same way: the selector only toggles entry point / descriptor, not
     * the bytes-to-string mapping of the payload. */

    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return 0;
    memcpy(buf, data, size);
    buf[size] = '\0';

    /* Derive a mode from the payload itself without stripping bytes, so the
     * PoC remains intact as a template string. */
    unsigned mode = (unsigned)((unsigned char)buf[0]) & 3u;

    /*
     * EXPLORE BEFORE ANCHOR:
     * Route the SAME input shape through lwan_tpl_compile_string (the 2-arg
     * sibling entry, previously uncovered) and through a differently-typed
     * descriptor first.  On the fixed build this all runs; on the vulnerable
     * build whichever call first over-reads crashes with a DIFFERENT stack
     * (different descriptor / different entry point) than the known PoC path.
     */

    struct lwan_tpl *t_simple =
        lwan_tpl_compile_string(buf, simple_desc);

    struct lwan_tpl *t_public =
        lwan_tpl_compile_string(buf, file_list_desc);

    /*
     * Oracle: lwan_tpl_compile_string is documented as equivalent to
     * lwan_tpl_compile_string_full(..., 0) (no CONST flag).  Compiling the
     * exact same bytes with the exact same descriptor must agree on
     * success/failure.  A correct parser is deterministic: identical input +
     * identical descriptor => identical accept/reject decision.  If the two
     * disagree, the parser's accept/reject is non-deterministic, which no
     * sanitizer would flag.
     */
    struct lwan_tpl *t_public2 =
        lwan_tpl_compile_string_full(buf, file_list_desc,
                                     (enum lwan_tpl_flag)0);

    bool a = (t_public != nullptr);
    bool b = (t_public2 != nullptr);
    if (a != b) {
        fprintf(stderr,
                "[oracle:compile-determinism] same bytes+descriptor gave "
                "accept=%d via compile_string but accept=%d via "
                "compile_string_full\n",
                (int)a, (int)b);
        std::abort();
    }

    /*
     * ANCHOR LAST: reproduce the originally shaped path with the CONST flag.
     * On the vulnerable build the PoC over-reads here as before; on the fixed
     * build this returns and the whole harness has already exercised the
     * sibling entry points above.
     */
    struct lwan_tpl *t_anchor =
        lwan_tpl_compile_string_full(buf, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    if (t_simple)
        lwan_tpl_free(t_simple);
    if (t_public)
        lwan_tpl_free(t_public);
    if (t_public2)
        lwan_tpl_free(t_public2);
    if (t_anchor)
        lwan_tpl_free(t_anchor);

    (void)mode;
    free(buf);
    return 0;
}