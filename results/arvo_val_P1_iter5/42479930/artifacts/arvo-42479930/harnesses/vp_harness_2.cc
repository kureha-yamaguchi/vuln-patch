#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

// H3: drive the compiled template through the EXECUTION stage
// (lwan_tpl_apply_with_buffer), a path no accepted harness exercises.
// If post_process_template succeeds on a chunk array that was never
// terminated by ACTION_LAST, the interpreter walks the chunk pointers
// past the end of the heap array. This opens a route into the region
// that the compile-only reference harness never reaches.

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

// Sequence generator that yields a small, bounded number of items so
// the iteration-block interpreter actually runs the body a few times.
static int directory_list_generator(struct coro *coro, void *data)
{
    struct file_list *fl = (struct file_list *)data;
    int i = (int)(intptr_t)coro_get_storage(coro);

    if (i >= 2)
        return 0;

    fl->file_list.icon = "i";
    fl->file_list.icon_alt = "ia";
    fl->file_list.name = "n";
    fl->file_list.type = "t";
    fl->file_list.size = i;
    fl->file_list.unit = "u";
    fl->file_list.zebra_class = (i & 1) ? "odd" : "even";

    coro_set_storage(coro, (void *)(intptr_t)(i + 1), NULL);
    return 1;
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
    // Keep the PoC's bytes-to-API mapping: template text is the raw
    // fuzz bytes, NUL-terminated, passed as `string`.
    static char copy[32768];

    if (size > sizeof(copy) - 1)
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    struct lwan_tpl *tpl = lwan_tpl_compile_string_full(
        copy, file_list_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    // NEW ROUTE: run the compiled program through the interpreter.
    // This is the stage the reference harness never reaches. If compile
    // accepted an array that was not terminated by ACTION_LAST, the
    // apply walk reads chunks past the heap allocation.
    struct file_list instance;
    memset(&instance, 0, sizeof(instance));
    instance.full_path = "/tmp/x";
    instance.rel_path = "x";
    instance.readme = "readme";
    instance.file_list.generator = directory_list_generator;

    struct lwan_strbuf buf;
    if (lwan_strbuf_init(&buf)) {
        lwan_tpl_apply_with_buffer(tpl, &buf, &instance);
        lwan_strbuf_free(&buf);
    }

    lwan_tpl_free(tpl);
    return 1;
}