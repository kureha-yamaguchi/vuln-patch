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

/* Generator that drives the iteration block at least once, then stops.
 * Returning non-zero once makes the apply executor step into the body chunks
 * (following cd->chunk / the ACTION_START_ITER..ACTION_END_ITER range built by
 * post_process_template), then returning zero terminates the sequence. */
static int directory_list_generator(struct coro *coro, void *data)
{
    /* Use coro_yield state via a simple static counter keyed on the data ptr.
       We cannot store per-call state safely, so just emit a single iteration:
       first call returns 1 (one element), subsequent returns 0. The template
       executor calls this repeatedly; we gate on a coro-local flag using the
       data pointer identity is unreliable, so use a thread-local toggle. */
    static __thread int emitted = 0;
    (void)coro;
    (void)data;
    if (!emitted) {
        emitted = 1;
        return 1;
    }
    emitted = 0;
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    struct lwan_tpl *tpl;

    /* Same bytes-to-API mapping as the reference harness: the fuzz bytes are a
       NUL-terminated template string. This keeps the recorded PoC a valid seed. */
    if (size > sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* ANCHOR: the exact call the reference harness makes and the PoC was shaped
       for. On the vulnerable build this already reaches post_process_template via
       parse_string -> parser_shutdown. */
    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    /* NEW ROUTE (H6): if the template compiled successfully, EXECUTE it.
       lwan_tpl_apply walks the compiled chunk program to ACTION_LAST and
       follows cd->chunk pointers that post_process_template installed for
       ACTION_START_ITER / ACTION_IF_VARIABLE_NOT_EMPTY blocks. A cd->chunk
       pointing at (or past) the array end, or a program without a proper
       sentinel, is dereferenced here during apply rather than during compile.
       This is a consumer of the same potentially-unterminated/ill-shaped
       chunk array that the crash root cause concerns.

       Build a filled struct so sequence/variable accesses resolve to real
       pointers and the executor steps through the body chunks. */
    struct file_list fl;
    memset(&fl, 0, sizeof(fl));
    fl.full_path = "full";
    fl.rel_path = "rel";
    fl.readme = "readme";
    fl.file_list.generator = directory_list_generator;
    fl.file_list.icon = "icon";
    fl.file_list.icon_alt = "icon_alt";
    fl.file_list.name = "name";
    fl.file_list.type = "type";
    fl.file_list.size = 42;
    fl.file_list.unit = "unit";
    fl.file_list.zebra_class = "zebra";

    struct lwan_strbuf *out = lwan_strbuf_new();
    if (out) {
        /* lwan_tpl_apply_with_buffer drives the chunk-program executor over
           the compiled template into our buffer — the consumer pattern H6
           targets. */
        (void)lwan_tpl_apply_with_buffer(tpl, out, &fl);
        lwan_strbuf_free(out);
    }

    lwan_tpl_free(tpl);
    return 1;
}