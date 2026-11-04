#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

// Reference struct / descriptor, kept so the PoC bytes map identically.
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
 * ROOT CAUSE (from the crash report)
 * ----------------------------------
 * post_process_template() walks the chunk array that was grown by
 * lwan_array_append_heap() during parsing.  When it meets an
 * ACTION_IF_VARIABLE_NOT_EMPTY (the "{{var?}}" form) or ACTION_START_ITER
 * chunk it scans FORWARD with a bare `chunk++` looking for the matching
 * END chunk, trusting that a matching END and an ACTION_LAST terminator
 * both actually exist inside the allocated array.  The PoC
 *     {{rel_path?}}{{/rel_path}}
 * violates that assumption: the opening "?" chunk and the closing
 * "{{/rel_path}}" chunk are emitted with mismatched `data` pointers, so the
 * inner loop never finds its break condition before running off the end of
 * the heap array -> READ of size 4 past the allocation.
 *
 * The real invariant that ANY correct implementation must preserve is:
 *     a successfully compiled template exposes a chunk program that is
 *     self-consistent and can be freed without touching memory outside the
 *     array.  We cannot inspect chunks from here (internal type), but we can
 *     exercise the SAME parsed state through DIFFERENT public entry points
 *     and a DIFFERENT call sequence than the reference harness, so the
 *     stack reaching post_process_template differs, and add a metamorphic
 *     oracle on the public contract of lwan_tpl_compile_string*.
 *
 * DIFFERENT PATH / FINDING
 * ------------------------
 *  - We drive the input through lwan_tpl_compile_string() (the 2-arg
 *    route-in that no existing target reaches) as well as
 *    lwan_tpl_compile_string_full() with varying flags, so the entry path
 *    into post_process_template differs from the reference harness.
 *  - We add an [oracle] metamorphic check: compiling the same source text
 *    twice, back to back, must agree on success/failure.  A fix that only
 *    papers over the symptom (e.g. by leaving the parser in an
 *    order-dependent half-state) would be caught here where ASan is silent.
 */

static struct lwan_tpl *compile_one(const char *src, int which)
{
    switch (which & 1) {
    case 0:
        return lwan_tpl_compile_string_full(
            src, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    default:
        /* route-in that the reference harness never uses */
        return lwan_tpl_compile_string(src, file_list_desc);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* First byte selects the entry point; remainder is the template text,
       preserving the PoC bytes-to-API mapping (the PoC starts with '{',
       which simply selects route 0 and leaves the template intact). */
    int which = data[0];

    /* NUL-terminated copy of the whole input: keep the reference harness
       mapping so the recorded PoC remains a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* First compile: a route-in that differs from the original target. */
    struct lwan_tpl *a = compile_one(copy, which);
    bool ok_a = (a != NULL);

    /* Second compile of the identical source via the OTHER route.
       Deterministic compilation implies both must agree on
       success/failure for any correct implementation. */
    struct lwan_tpl *b = compile_one(copy, which + 1);
    bool ok_b = (b != NULL);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:tpl-compile-determinism] same source compiled "
                "differently across entry points: full=%d simple=%d\n",
                (which & 1) == 0 ? ok_a : ok_b,
                (which & 1) == 0 ? ok_b : ok_a);
        std::abort();
    }

    if (a)
        lwan_tpl_free(a);
    if (b)
        lwan_tpl_free(b);

    free(copy);
    return (ok_a || ok_b) ? 1 : 0;
}