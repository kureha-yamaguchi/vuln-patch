#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

// Reference descriptor set, but we route the SAME input through a DIFFERENT
// entry point (lwan_tpl_compile_string, the public 2-arg wrapper that the
// original harness does NOT call) AND through lwan_tpl_compile_string_full
// with a DIFFERENT descriptor table and a DIFFERENT flag, so the stack to
// post_process_template differs and the chunk layout differs.
//
// On top of that we add a metamorphic oracle that no sanitizer performs:
// compiling the SAME template string twice must yield the SAME success/failure
// verdict (determinism / idempotence of the compiler). A fix that only
// suppressed the overflow symptom but left post_process_template's chunk
// bookkeeping in a state that depends on heap contents would diverge here.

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

// A deliberately MINIMAL descriptor table: only a single string var plus a
// nested sequence whose inner descriptor is also minimal. Driving the same
// {{...?}}{{/...}} / {{#...}}{{/...}} shapes through this smaller symbol table
// exercises a different ACTION_IF_VARIABLE_NOT_EMPTY / ACTION_START_ITER
// matching path inside post_process_template.
struct small_struct {
    const char *rel_path;
    struct {
        coro_function_t generator;
        const char *name;
    } items;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct small_struct
static const struct lwan_var_descriptor small_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_SEQUENCE(items,
                     directory_list_generator,
                     ((const struct lwan_var_descriptor[]){
                         TPL_VAR_STR(items.name),
                         TPL_VAR_SENTINEL,
                     })),
    TPL_VAR_SENTINEL,
};

static bool compile_once(const char *str,
                         const struct lwan_var_descriptor *desc,
                         bool use_full,
                         enum lwan_tpl_flag flags)
{
    struct lwan_tpl *tpl;
    if (use_full)
        tpl = lwan_tpl_compile_string_full(str, desc, flags);
    else
        tpl = lwan_tpl_compile_string(str, desc);

    bool ok = (tpl != NULL);
    if (tpl)
        lwan_tpl_free(tpl);
    return ok;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the PoC bytes-to-API mapping: NUL-terminated copy of (data, size).
    char *copy = (char *)malloc(size + 1);
    if (!copy)
        return 0;
    memcpy(copy, data, size);
    copy[size] = '\0';

    // Pick a routing mode from the first byte so mutations explore all the
    // sibling entry points, while the PoC itself (byte 0 = '{') still lands on
    // a meaningful path.
    uint8_t selector = size ? data[0] : 0;

    const struct lwan_var_descriptor *desc =
        (selector & 0x01) ? small_desc : file_list_desc;

    bool use_full = (selector & 0x02) != 0;

    enum lwan_tpl_flag flags =
        (selector & 0x04) ? LWAN_TPL_FLAG_CONST_TEMPLATE
                          : (enum lwan_tpl_flag)0;

    // ---- Primary compile along a path the original set did NOT walk:
    //      lwan_tpl_compile_string (2-arg wrapper) and/or a different
    //      descriptor table / flag combination.
    bool first = compile_once(copy, desc, use_full, flags);

    // ---- Metamorphic / determinism oracle:
    //      Compiling the exact same template string with the exact same
    //      descriptor and flags must produce the same verdict every time.
    //      post_process_template walks heap-allocated chunk arrays and writes
    //      back into them; a result that depends on prior heap state (freed
    //      memory, uninitialised chunk->data, etc.) would make the verdict
    //      unstable. No sanitizer reports a stable-but-wrong result; this does.
    bool second = compile_once(copy, desc, use_full, flags);

    if (first != second) {
        fprintf(stderr,
                "[oracle:tpl-compile-nondeterministic] same template/descriptor "
                "gave different compile verdicts (%d vs %d)\n",
                (int)first, (int)second);
        std::abort();
    }

    // ---- Cross-wrapper equivalence oracle:
    //      lwan_tpl_compile_string(s, d) must behave identically to
    //      lwan_tpl_compile_string_full(s, d, 0) for the SAME descriptor,
    //      since the former is defined as the latter with no flags. If a fix
    //      diverged the two wrappers' post-processing, acceptance would differ.
    bool via_wrapper = compile_once(copy, desc, /*use_full=*/false,
                                    (enum lwan_tpl_flag)0);
    bool via_full = compile_once(copy, desc, /*use_full=*/true,
                                 (enum lwan_tpl_flag)0);
    if (via_wrapper != via_full) {
        fprintf(stderr,
                "[oracle:tpl-wrapper-mismatch] compile_string vs "
                "compile_string_full(flags=0) disagree (%d vs %d)\n",
                (int)via_wrapper, (int)via_full);
        std::abort();
    }

    free(copy);
    return 0;
}