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

/* A second, differently-shaped descriptor set. post_process_template matches
 * conditional/iteration start and end chunks by comparing chunk->data (a pointer
 * into THIS descriptor table). Re-driving the same template text against a
 * different table exercises the same unchecked forward-walk from another angle:
 * the "matching end" pointer-equality condition can fail for inputs that look
 * balanced textually but whose descriptor pointers differ. */
struct alt_struct {
    const char *rel_path;
    const char *other;
    struct {
        coro_function_t generator;
        const char *name;
    } rel_path_seq;
};

static int alt_generator(struct coro *, void *)
{
    return 0;
}

#undef TPL_STRUCT
#define TPL_STRUCT struct alt_struct
static const struct lwan_var_descriptor alt_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(other),
    TPL_VAR_SEQUENCE(rel_path_seq,
                     alt_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(rel_path_seq.name),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Keep the reference harness's exact bytes-to-API mapping so the recorded
     * PoC remains a valid seed: NUL-terminated copy of the raw bytes, no
     * length prefix, no re-encoding. */
    if (size == 0)
        return 0;

    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    /* Derive a few exploration knobs from the trailing byte so mutations of the
     * PoC steer which sibling paths get driven, without disturbing the template
     * text that must stay faithful to the seed. */
    unsigned char knob = data[size - 1];

    /* Path 1: the anchor. Exactly the reference call that recorded the crash. */
    struct lwan_tpl *tpl1 =
        lwan_tpl_compile_string_full(copy, file_list_desc,
                                     LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Path 2: sibling entry point lwan_tpl_compile_string, which routes into the
     * same parse_string -> parser_shutdown -> post_process_template chain but
     * with flags == 0 (template text NOT treated as const). Same root cause,
     * different flag state through post_process_template. */
    struct lwan_tpl *tpl2 = nullptr;
    if (knob & 0x01)
        tpl2 = lwan_tpl_compile_string(copy, file_list_desc);

    /* Path 3: same text against a differently-shaped descriptor table. The
     * matching logic in post_process_template compares chunk->data pointers that
     * point into this table; a different layout exercises the same unchecked
     * forward scan for the matching end chunk. */
    struct lwan_tpl *tpl3 = nullptr;
    if (knob & 0x02)
        tpl3 = lwan_tpl_compile_string_full(copy, alt_desc,
                                            LWAN_TPL_FLAG_CONST_TEMPLATE);

    /* Metamorphic / consistency check: both public compile entry points parse
     * the SAME template with the SAME descriptor and must agree on acceptance.
     * lwan_tpl_compile_string is lwan_tpl_compile_string_full with flags 0, so
     * for the parse/post-process stage (the region under test) a divergence in
     * success means the forward-walk reached a different termination along one
     * path but not the other -- a genuine consistency violation in the touched
     * code. Only compared when both were actually invoked on identical args. */
    struct lwan_tpl *tpl_cmp = nullptr;
    if ((knob & 0x04) && !(knob & 0x01)) {
        tpl_cmp = lwan_tpl_compile_string(copy, file_list_desc);
        bool a = (tpl1 != nullptr);
        bool b = (tpl_cmp != nullptr);
        if (a != b)
            __builtin_trap();
    }

    if (tpl1)
        lwan_tpl_free(tpl1);
    if (tpl2)
        lwan_tpl_free(tpl2);
    if (tpl3)
        lwan_tpl_free(tpl3);
    if (tpl_cmp)
        lwan_tpl_free(tpl_cmp);

    free(copy);
    return 0;
}