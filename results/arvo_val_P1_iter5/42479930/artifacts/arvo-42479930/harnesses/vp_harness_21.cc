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

extern "C" int directory_list_generator(struct coro *, void *)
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

// The sequence variable's name in the descriptor table is "file_list".
// Building an iteration block {{#file_list}}...{{/file_list}} that ends
// exactly at the closing "}}" forces the ACTION_START_ITER branch of
// post_process_template to scan for ACTION_END_ITER with no sentinel after
// it (H1). This is a different branch / different crash-frame line than the
// recorded `?` (ACTION_IF_VARIABLE_NOT_EMPTY) PoC.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Carve a mode selector from the first byte so the fuzzer can steer
    // between the iteration-scaffolded variant and the raw anchor, and let
    // the rest of the bytes be the template body.
    unsigned char mode = 0;
    const uint8_t *body = data;
    size_t body_size = size;
    if (size >= 1) {
        mode = data[0];
        body = data + 1;
        body_size = size - 1;
    }

    // Cap body so the spliced template fits a fixed buffer.
    if (body_size > 16384)
        body_size = 16384;

    // ---- Route A: iteration-scaffolded template (H1 new branch) ----
    // We emit the iteration opener/closer verbatim around the fuzzed body so
    // the fuzzer starts inside the iteration dialect instead of having to
    // rediscover it. The template deliberately ENDS at the closing "}}" so
    // that the parser may stop without emitting ACTION_LAST, exercising the
    // unbounded ACTION_START_ITER scan in post_process_template.
    //
    // We vary the closing tag name from the fuzz bytes (via `mode`) so that
    // mismatched start/end iter names (prev_index != start_index) keep the
    // inner scan looking forever -> relies entirely on ACTION_LAST.
    {
        static char buf[32768];
        size_t pos = 0;

        const char *opener = "{{#file_list}}";
        size_t opener_len = strlen(opener);
        memcpy(buf + pos, opener, opener_len);
        pos += opener_len;

        // splice fuzz body as the inner content of the iteration
        memcpy(buf + pos, body, body_size);
        pos += body_size;

        // Closing tag: name chosen from `mode` so mutations can produce
        // both matching ({{/file_list}}) and mismatching ({{/other}})
        // closers. A mismatched name means the inner scan never finds a
        // matching ACTION_END_ITER and depends solely on the sentinel.
        const char *closer;
        switch (mode & 0x3) {
        case 0: closer = "{{/file_list}}"; break;   // matching -> END_ITER match
        case 1: closer = "{{/rel_path}}"; break;    // mismatched name
        case 2: closer = "{{/full_path}}"; break;   // mismatched name
        default: closer = "{{/file_list}}"; break;
        }
        size_t closer_len = strlen(closer);
        if (pos + closer_len < sizeof(buf) - 1) {
            memcpy(buf + pos, closer, closer_len);
            pos += closer_len;
        }
        buf[pos] = '\0';

        // Drive this iteration-shaped input through the public compile API
        // (the `_full` entry, matching the reference bytes-to-API mapping).
        struct lwan_tpl *tpl =
            lwan_tpl_compile_string_full(buf, file_list_desc,
                                         LWAN_TPL_FLAG_CONST_TEMPLATE);
        if (tpl)
            lwan_tpl_free(tpl);
    }

    // ---- Route B: raw fuzz body through a DIFFERENT public entry point ----
    // lwan_tpl_compile_string is a distinct public entry (not _full) that is
    // in the reachable region. Driving the raw bytes here exercises the same
    // parse_string / parser_shutdown / post_process_template chain via a
    // path the reference harness does not take, and lets the fuzzer explore
    // other opener kinds (? ^ {{{) that also end at a closing "}}".
    {
        static char buf2[32768];
        memcpy(buf2, body, body_size);
        buf2[body_size] = '\0';

        struct lwan_tpl *tpl2 =
            lwan_tpl_compile_string(buf2, file_list_desc);
        if (tpl2)
            lwan_tpl_free(tpl2);
    }

    return 0;
}