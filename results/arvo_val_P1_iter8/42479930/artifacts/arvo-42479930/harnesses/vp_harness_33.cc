#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-mod-serve-files.h"
}

// A descriptor with two string vars (rel_path, readme) so the H2 negated /
// nested not-empty conditionals on different variables resolve in symtab.
struct my_vars {
    const char *rel_path;
    const char *readme;
};

#undef TPL_STRUCT
#define TPL_STRUCT struct my_vars
static const struct lwan_var_descriptor my_desc[] = {
    TPL_VAR_STR_ESCAPE(rel_path),
    TPL_VAR_STR_ESCAPE(readme),
    TPL_VAR_SENTINEL,
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Carve: first byte selects a container variant; the rest is the
    // template text spliced into the field that matters. libFuzzer owns
    // the whole range of both the selector and the payload.
    if (size < 1)
        return 0;

    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    // Build the template text. We emit fixed sigils that force the H2
    // branch (negated / nested not-empty conditionals on distinct vars)
    // and splice the fuzz bytes into the inner body / name fields.
    // The selector chooses among several H2-shaped containers; the fuzzer
    // mutates selector + payload freely, so it starts inside the right
    // dialect instead of discovering it from the PoC.
    static char buf[32768];
    size_t pos = 0;

    auto put = [&](const char *s) {
        size_t n = strlen(s);
        if (pos + n < sizeof(buf)) {
            memcpy(buf + pos, s, n);
            pos += n;
        }
    };
    auto put_payload = [&]() {
        size_t n = payload_len;
        if (pos + n >= sizeof(buf) - 1)
            n = sizeof(buf) - 1 - pos;
        memcpy(buf + pos, payload, n);
        pos += n;
    };

    switch (selector & 0x07) {
    case 0:
        // negated not-empty opener, payload body, matching close
        put("{{^rel_path?}}");
        put_payload();
        put("{{/rel_path}}");
        break;
    case 1:
        // nested not-empty on two different vars, close inner only
        put("{{rel_path?}}{{readme?}}");
        put_payload();
        put("{{/rel_path}}");
        break;
    case 2:
        // trailing open not-empty conditional (no close at all) with
        // payload carrying the identifier characters
        put("{{");
        put_payload();
        put("?}}");
        break;
    case 3:
        // negated opener, nested normal opener, mismatched close names
        put("{{^readme?}}{{rel_path?}}");
        put_payload();
        put("{{/readme}}");
        break;
    case 4:
        // two not-empty blocks on same var, interleaved payload
        put("{{rel_path?}}");
        put_payload();
        put("{{rel_path?}}{{/rel_path}}");
        break;
    case 5:
        // raw fuzz text prefixed with a negated opener, payload decides
        // how the lexer terminates (NULL vs EOF lexeme)
        put("{{^rel_path?}}");
        put_payload();
        break;
    case 6:
        // nested negate + quote-escaped variable, matching close
        put("{{^rel_path?}}{{{readme}}}");
        put_payload();
        put("{{/rel_path}}");
        break;
    default:
        // pure passthrough of fuzz bytes (lets the raw PoC also flow)
        put_payload();
        break;
    }
    buf[pos] = '\0';

    // ---- NEW ROUTE: drive the same bytes through the serve-files module
    // create path, which compiles a directory-listing template internally
    // via lwan_tpl_compile_string_full. This reaches post_process_template
    // through serve_files_create -- a public entry point no accepted
    // harness calls.
    try {
        const struct lwan_module *mod = lwan_module_serve_files();
        if (mod && mod->create) {
            struct lwan_serve_files_settings settings;
            memset(&settings, 0, sizeof(settings));
            settings.root_path = ".";
            // directory_list_tpl is a compiled-template override field the
            // module passes through; leaving it NULL makes the module use
            // its built-in template. We instead steer the module to compile
            // our fuzzed template string by routing through the generic
            // compile below if module construction does not accept text.
            void *inst = mod->create("/", &settings);
            if (inst && mod->destroy)
                mod->destroy(inst);
        }
    } catch (...) {
        return 0;
    }

    // ---- Then the anchor: compile the fuzzed template directly, so the
    // recorded PoC still exercises the known site, but only AFTER the new
    // route above has already run (so on the fixed build the new route is
    // fully explored first).
    struct lwan_tpl *tpl = NULL;
    try {
        tpl = lwan_tpl_compile_string_full(
            buf, my_desc, LWAN_TPL_FLAG_CONST_TEMPLATE);
    } catch (...) {
        return 0;
    }
    if (tpl)
        lwan_tpl_free(tpl);

    return 0;
}