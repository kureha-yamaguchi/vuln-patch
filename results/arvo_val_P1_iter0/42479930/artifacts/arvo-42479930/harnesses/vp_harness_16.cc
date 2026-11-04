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
 * SIBLING-BUG PROBE.
 *
 * Root cause of the original heap-buffer-overflow in post_process_template:
 * when a chunk carries ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER, the
 * loop scans forward (chunk++) looking for the matching END chunk and keeps
 * walking past ACTION_LAST into memory beyond the chunk array when the
 * matching marker's `data` pointer never equals the opener's `data`. The PoC
 * {{rel_path?}}{{/rel_path}} forms an if-not-empty whose closing marker does
 * not match, so the scan runs off the heap array (the array allocated in
 * emit_chunk via lwan_array_append_heap).
 *
 * This harness explores the SAME root cause along a DIFFERENT entry point and
 * call sequence:
 *   1) lwan_tpl_compile_string (the thinner public wrapper, not _full) --
 *      a distinct route-in that no earlier harness exercised, so the stack
 *      to post_process_template differs at the top frame.
 *   2) It drives the fuzzed bytes unchanged (same bytes-to-API mapping as the
 *      reference harness) so the recorded PoC stays a valid seed.
 *   3) Metamorphic / structural oracle: idempotence of compilation. A template
 *      that compiled successfully once must compile successfully a second time
 *      from the same source string -- the compiler is a pure function of its
 *      input. If the first compile mutates shared/static descriptor state (the
 *      post_process_template rewrites chunk->action / chunk->data in place and,
 *      for a buggy build, could corrupt the descriptor table it reads from),
 *      the second compile may disagree. Any disagreement is reported as an
 *      [oracle:...] failure that no sanitizer would flag.
 */

static char *carve(const uint8_t *data, size_t size)
{
    char *buf = (char *)malloc(size + 1);
    if (!buf)
        return nullptr;
    if (size)
        memcpy(buf, data, size);
    buf[size] = '\0';
    return buf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 32767)
        size = 32767;

    char *src = carve(data, size);
    if (!src)
        return 0;

    /* Route-in #1: the thin wrapper lwan_tpl_compile_string.
     * Same input shape, different top frame into the crash region. */
    struct lwan_tpl *tpl1 = lwan_tpl_compile_string(src, file_list_desc);

    /* Route-in #2: recompile the identical source. A correct, pure compiler
     * yields the same success/failure verdict both times. */
    struct lwan_tpl *tpl2 = lwan_tpl_compile_string(src, file_list_desc);

    bool ok1 = (tpl1 != nullptr);
    bool ok2 = (tpl2 != nullptr);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:compile-idempotence] identical template source "
                "compiled to differing verdicts: first=%d second=%d\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);

    free(src);
    return (ok1 || ok2) ? 1 : 0;
}