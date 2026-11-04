#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

// Same descriptor shape as the reference harness so that identifiers like
// rel_path / file_list resolve in the symtab and chunks get emitted. This
// keeps the recorded PoC a valid seed.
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

// H5: route into the region through lwan_tpl_compile_string(), the public
// wrapper that uses DEFAULT (non-const) template flags rather than
// LWAN_TPL_FLAG_CONST_TEMPLATE. That public entry point is NOT exercised by
// any accepted harness and selects a different lexeme-ownership / chunk-flag
// regime around the same unterminated chunk array that post_process_template
// walks past. The fuzzer owns the full template text.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Carve: use the very first byte as a mode selector so the fuzzer can
    // drive the same bytes down distinct public entry points. Give libFuzzer
    // the whole range of this control field (do not clamp to one value).
    uint8_t mode = data[0];
    const uint8_t *body = data + 1;
    size_t body_size = size - 1;

    // NUL-terminated copy of the remaining fuzz bytes -> template string.
    char *copy = (char *)malloc(body_size + 1);
    if (!copy)
        return 0;
    if (body_size)
        memcpy(copy, body, body_size);
    copy[body_size] = '\0';

    struct lwan_tpl *tpl = NULL;

    // Primary new route: non-const flag mode via lwan_tpl_compile_string.
    // The low bit chooses between the two public compile entry points so the
    // fuzzer explores both ownership regimes from the same seed; even values
    // take the non-const wrapper first (the H5 target).
    if (mode & 1u) {
        tpl = lwan_tpl_compile_string_full(copy, file_list_desc,
                                           LWAN_TPL_FLAG_CONST_TEMPLATE);
    } else {
        // lwan_tpl_compile_string() -> lwan_tpl_compile_string_full() with
        // default flags (no CONST_TEMPLATE). This is the assigned H5 variant.
        tpl = lwan_tpl_compile_string(copy, file_list_desc);
    }

    if (tpl)
        lwan_tpl_free(tpl);

    free(copy);
    return tpl ? 1 : 0;
}