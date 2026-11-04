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

/* Generator returning 0/false immediately: a clean, properly-terminated
 * sequence of length zero. This exercises the ACTION_START_ITER /
 * ACTION_END_ITER walk in the compiled program without hand-building any
 * coro state -- lwan_tpl_apply owns and drives the coro itself. */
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Same bytes-to-API mapping as the reference harness: a NUL-terminated
     * copy of the fuzz bytes becomes the template `string`. This keeps the
     * recorded PoC a valid seed. */
    static char copy[32768];
    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    /* NEW ROUTE (H6): run the compiled program through lwan_tpl_apply, which
     * walks the chunk array built & rewritten by post_process_template,
     * dereferencing cd->chunk pointers (the `chunk + 1` after END_ITER and
     * the not-empty END targets). If post_process_template left a cd->chunk
     * pointing at or past the array end, the consumer dereferences it here
     * rather than at compile time.
     *
     * The struct is fully zero-initialised and matches the descriptor; the
     * sequence generator is the clean callback above. lwan_tpl_apply owns the
     * coro it creates and the strbuf it returns, so we only free the strbuf. */
    struct file_list fl;
    memset(&fl, 0, sizeof(fl));
    fl.full_path = "";
    fl.rel_path = "";
    fl.readme = "";
    fl.file_list.generator = directory_list_generator;
    fl.file_list.icon = "";
    fl.file_list.icon_alt = "";
    fl.file_list.name = "";
    fl.file_list.type = "";
    fl.file_list.size = 0;
    fl.file_list.unit = "";
    fl.file_list.zebra_class = "";

    struct lwan_strbuf *out = lwan_tpl_apply(tpl, &fl);
    if (out)
        lwan_strbuf_free(out);

    lwan_tpl_free(tpl);

    return 1;
}