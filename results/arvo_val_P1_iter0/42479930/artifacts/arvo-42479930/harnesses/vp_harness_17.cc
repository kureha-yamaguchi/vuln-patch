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
 * Root cause under study: post_process_template() walks forward from a
 * block-opening chunk (ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER)
 * searching for its matching terminator, and can read past the end of the
 * chunk array when the terminator-matching condition is never satisfied
 * before the sentinel. The original PoC triggers the IF branch via the
 * full descriptor. Here we route the SAME byte-to-string mapping through a
 * DIFFERENT entry point (lwan_tpl_compile_string, the 2-arg public wrapper)
 * and through a DIFFERENT, minimal descriptor exercising the ACTION_START_ITER
 * sibling path, so the stack into the faulting region differs.
 *
 * We also add a metamorphic oracle: compiling the exact same string twice
 * must yield the same success/failure verdict (compilation is a pure function
 * of (string, descriptor, flags)). A fix that leaves the parser in a path
 * whose behaviour depends on allocator/heap layout would diverge here even
 * without an ASan trap.
 */

struct seq_item {
    coro_function_t generator;
    const char *name;
    int value;
};

static int seq_generator(struct coro *, void *)
{
    return 0;
}

struct doc {
    const char *title;
    const char *body;
    struct seq_item items;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct doc
static const struct lwan_var_descriptor doc_desc[] = {
    TPL_VAR_STR_ESCAPE(title),
    TPL_VAR_STR(body),
    TPL_VAR_SEQUENCE(items,
                     seq_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.name),
                         TPL_VAR_INT(items.value),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-string mapping as the reference harness: copy the raw
       input verbatim into a NUL-terminated buffer, no length prefix, no
       re-encoding. This keeps the recorded PoC a valid seed. */
    if (size == 0)
        return 0;
    if (size > 32767)
        size = 32767;

    char *str = (char *)malloc(size + 1);
    if (!str)
        return 0;
    memcpy(str, data, size);
    str[size] = '\0';

    /* Entry point #1: the 2-arg public wrapper (lwan_tpl_compile_string),
       which this set has NOT exercised, driving the START_ITER-capable
       descriptor. Different route into parse_string -> parser_shutdown ->
       post_process_template than lwan_tpl_compile_string_full. */
    struct lwan_tpl *tpl1 =
        lwan_tpl_compile_string(str, doc_desc);

    /* Entry point #2: the full variant with CONST flag, same string/descriptor.
       Metamorphic oracle: the compile verdict must be stable across identical
       calls. If one succeeds and the other fails, the parser's acceptance is
       not a pure function of its inputs -- a structural invariant violation
       that no sanitizer reports. */
    struct lwan_tpl *tpl2 =
        lwan_tpl_compile_string_full(str, doc_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Third identical compile to cross-check determinism without the flag. */
    struct lwan_tpl *tpl3 =
        lwan_tpl_compile_string(str, doc_desc);

    bool ok1 = (tpl1 != nullptr);
    bool ok3 = (tpl3 != nullptr);

    if (ok1 != ok3) {
        fprintf(stderr,
                "[oracle:compile_determinism] identical lwan_tpl_compile_string "
                "calls disagreed on success (%d vs %d)\n",
                (int)ok1, (int)ok3);
        std::abort();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);
    if (tpl3)
        lwan_tpl_free(tpl3);

    free(str);
    return 0;
}