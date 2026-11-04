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
 * H1: drive the ACTION_START_ITER branch of post_process_template.
 *
 * The iteration branch runs its own unbounded `for (prev_chunk=chunk;;chunk++)`
 * scan looking for ACTION_END_ITER with a matching start_index, relying on
 * ACTION_LAST as the terminator. If the template ends exactly at a closing
 * `}}` without the ACTION_LAST sentinel being emitted, this scan walks off the
 * heap chunk array -- a separate loop from the `?` branch named by the PoC.
 *
 * To put the fuzzer *inside* the iteration dialect from the start, we wrap the
 * raw fuzz bytes in an iteration container `{{#file_list}} ... {{/file_list}}`
 * when a carved control byte selects that mode, and splice the fuzz bytes into
 * the loop body. The fuzzer also gets a raw-passthrough mode so it can keep
 * exploring the plain anchor and mutate the PoC freely.
 *
 * NEW ROUTE: this harness constructs the `#` container itself (the reference
 * harness never does), so the iteration scan in post_process_template is the
 * one being stressed, not the `?` scan.
 *
 * ORACLE: compilation determinism. Compiling the identical NUL-terminated
 * string twice with the same descriptor and flags must yield the same
 * success/failure outcome. A correct compiler is a pure function of
 * (string, descriptor, flags); if the two passes disagree, something in the
 * region (e.g. a fix that papers over the missing-sentinel state with
 * uninitialised / stale memory reads) is producing non-deterministic results.
 */

static struct lwan_tpl *compile(const char *s)
{
    return lwan_tpl_compile_string_full(s, file_list_desc,
                                        LWAN_TPL_FLAG_CONST_TEMPLATE);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1)
        return 0;

    /* Carve one control byte: selects the container dialect. We give the
     * fuzzer the whole range; low bit decides wrap vs. raw, next bit decides
     * whether to append the matching close tag or leave it off (so the
     * ACTION_LAST sentinel may be missing right after `}}`). */
    uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    /* Clamp payload length so the assembled template stays bounded. */
    static char tpl[32768];
    const char *open = "{{#file_list}}";
    const char *close = "{{/file_list}}";
    size_t open_len = strlen(open);
    size_t close_len = strlen(close);

    bool wrap = (ctrl & 1u) != 0;
    bool append_close = (ctrl & 2u) != 0;

    size_t pos = 0;

    if (wrap) {
        /* Force the ACTION_START_ITER branch by opening an iteration block. */
        if (pos + open_len < sizeof(tpl)) {
            memcpy(tpl + pos, open, open_len);
            pos += open_len;
        }
    }

    size_t avail = sizeof(tpl) - 1 - pos - (append_close ? close_len : 0);
    if (plen > avail)
        plen = avail;
    if (plen > 0) {
        memcpy(tpl + pos, payload, plen);
        pos += plen;
    }

    if (wrap && append_close) {
        if (pos + close_len < sizeof(tpl)) {
            memcpy(tpl + pos, close, close_len);
            pos += close_len;
        }
    }

    tpl[pos] = '\0';

    /* First compile: drives the assembled template through the full parse ->
     * parser_shutdown -> post_process_template path, exercising the iteration
     * scan when `wrap` is set. */
    struct lwan_tpl *t1 = compile(tpl);
    bool ok1 = (t1 != nullptr);

    /* Second compile of the identical bytes: determinism oracle. Both passes
     * are independent (separate parser state, fresh heap chunk array). */
    struct lwan_tpl *t2 = compile(tpl);
    bool ok2 = (t2 != nullptr);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:compile-determinism] identical template produced "
                "different compile outcomes: %d vs %d\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    if (t1)
        lwan_tpl_free(t1);
    if (t2)
        lwan_tpl_free(t2);

    return (ok1 || ok2) ? 1 : 0;
}