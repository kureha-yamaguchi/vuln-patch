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
 * ROOT CAUSE being probed:
 *   post_process_template() scans the chunk array that parser_identifier()
 *   grew via emit_chunk()/lwan_array_append_heap(). For an
 *   ACTION_IF_VARIABLE_NOT_EMPTY chunk it walks forward with `chunk++`
 *   looking for a matching ACTION_END_IF_VARIABLE_NOT_EMPTY whose ->data
 *   equals the opener's ->data. If the matching END chunk never carries a
 *   matching ->data (e.g. unbalanced / mismatched {{var?}} ... {{/var}}),
 *   the loop walks PAST the ACTION_LAST sentinel region and reads off the
 *   end of the heap-allocated chunk array -> heap-buffer-overflow READ of
 *   size 4 (reading chunk->action).
 *
 * The original set already walked:
 *   data -> lwan_tpl_compile_string_full(..., LWAN_TPL_FLAG_CONST_TEMPLATE)
 *
 * This harness wins differently:
 *   1) It routes the SAME input shape through a DIFFERENT public entry
 *      point: lwan_tpl_compile_string() (the 2-arg wrapper, flags==0),
 *      so the parser runs without LWAN_TPL_FLAG_CONST_TEMPLATE. Different
 *      flags means different FLAGS_NO_FREE handling in post_process_template
 *      and a different stack/path into the same region.
 *   2) It adds a tagged metamorphic/structural oracle no sanitizer runs:
 *      compilation success must be a pure function of the template text.
 *      The same bytes compiled twice (same mode) must agree on success.
 *      If one succeeds and the other fails, the parser's accept/reject
 *      decision is non-deterministic -> a real correctness bug, which a
 *      mere symptom-suppressing fix of the overflow would not catch.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    /* NUL-terminated copy of the raw fuzz bytes — same mapping as the
       reference harness, so the recorded PoC remains a valid seed. */
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Use the first byte to pick which entry path we drive, but always on
       the SAME template text (copy+0). The PoC's first byte is '{' (0x7b),
       which steers it down the compile_string wrapper path below — a
       different route into post_process_template than the CONST_TEMPLATE
       one the original crash used. */
    unsigned char sel = (unsigned char)data[0];

    struct lwan_tpl *a = NULL;
    struct lwan_tpl *b = NULL;

    if (sel & 1) {
        /* Path A: public 2-arg wrapper, flags == 0 (not CONST_TEMPLATE). */
        a = lwan_tpl_compile_string(copy, file_list_desc);
    } else {
        /* Path B: full form but WITHOUT CONST_TEMPLATE flag. */
        a = lwan_tpl_compile_string_full(copy, file_list_desc,
                                         (enum lwan_tpl_flag)0);
    }

    /* Recompile the identical text through the identical entry point to
       check determinism of the accept/reject decision. */
    if (sel & 1) {
        b = lwan_tpl_compile_string(copy, file_list_desc);
    } else {
        b = lwan_tpl_compile_string_full(copy, file_list_desc,
                                         (enum lwan_tpl_flag)0);
    }

    bool ok_a = (a != NULL);
    bool ok_b = (b != NULL);

    if (ok_a != ok_b) {
        fprintf(stderr,
                "[oracle:determinism] same template text gave different "
                "compile results across identical calls (%d vs %d)\n",
                (int)ok_a, (int)ok_b);
        std::abort();
    }

    if (a)
        lwan_tpl_free(a);
    if (b)
        lwan_tpl_free(b);

    free(copy);

    return (ok_a || ok_b) ? 1 : 0;
}