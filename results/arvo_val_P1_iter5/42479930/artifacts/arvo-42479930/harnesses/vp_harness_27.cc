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

/* Sequence generator: yields 0-2 items based on a counter stashed
 * in the coro. We cannot read yield values with the visible API, so
 * mirror the reference harness and simply terminate the sequence. */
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
 * H3: drive compiled templates through the EXECUTION stage
 * (lwan_tpl_apply_with_buffer) in addition to compilation. If
 * post_process_template lets a chunk array without ACTION_LAST survive,
 * the interpreter walks cd->chunk pointers off the end of the array.
 *
 * Anchor: pass (data,size) as a NUL-terminated string to
 * lwan_tpl_compile_string_full exactly like the reference harness, so
 * the recorded PoC stays valid. Then EXPLORE: if compilation succeeds,
 * run the template with lwan_tpl_apply_with_buffer against a populated
 * struct instance -- a route the accepted set drives, but we reach it
 * through the same anchored bytes with filled-in descriptor fields so
 * that variable chunks dereference real descriptors.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static char copy[32768];
    struct lwan_tpl *tpl;

    if (size > sizeof(copy))
        size = sizeof(copy) - 1;
    memcpy(copy, data, size);
    copy[size] = '\0';

    tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                       LWAN_TPL_FLAG_CONST_TEMPLATE);
    if (!tpl)
        return 0;

    /* Build a concrete instance of the descriptor struct with short
     * string literals so variable chunks have real data to dereference
     * during apply. The generator yields nothing (returns 0). */
    struct file_list instance;
    memset(&instance, 0, sizeof(instance));
    instance.full_path = "/tmp/x";
    instance.rel_path = "x";
    instance.readme = "r";
    instance.file_list.generator = directory_list_generator;
    instance.file_list.icon = "i";
    instance.file_list.icon_alt = "ia";
    instance.file_list.name = "n";
    instance.file_list.type = "t";
    instance.file_list.size = 1;
    instance.file_list.unit = "B";
    instance.file_list.zebra_class = "z";

    struct lwan_strbuf buf;
    if (lwan_strbuf_init(&buf)) {
        /* Execution stage: this follows cd->chunk pointers and iterates
         * chunks until ACTION_LAST -- if the chunk array was accepted
         * without a sentinel, this reads past the heap allocation. */
        lwan_tpl_apply_with_buffer(tpl, &buf, &instance);
        lwan_strbuf_free(&buf);
    }

    lwan_tpl_free(tpl);
    return 0;
}