#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
#include "lwan-config.h"
}

// Route H9: drive the fuzz bytes (same raw bytes the PoC carries, no
// re-encoding, no length prefix) straight into the lwan configuration
// parser. This reaches parse_key_value / lex_next via a public entry
// point (config_open_for_fuzzing + config_read_line) that the template
// path never touches, exercising the parallel lexer/state-machine that
// shares the "lexer sequence is complete and well paired at EOF"
// assumption with post_process_template.
//
// The config parser interprets `key = ${VAR:default}` env-var-default
// syntax; a truncated form like `k = ${X:` or `k = $` makes
// parse_key_value call lex_next again and trust the next lexeme to
// exist and be a string. We give libFuzzer the whole byte range so it
// can mutate toward those malformed tails.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // config_open_for_fuzzing takes (const uint8_t *data, size_t len)
    // and does not require NUL termination; feed the raw bytes exactly
    // as received, preserving the reference harness's byte-to-API shape.
    if (size == 0)
        return 0;

    struct config *conf = config_open_for_fuzzing(data, size);
    if (!conf)
        return 0;

    const struct config_line *line;
    unsigned int guard = 0;

    while ((line = config_read_line(conf)) != NULL) {
        switch (line->type) {
        case CONFIG_LINE_TYPE_LINE:
            // key = value (including ${VAR:default} expansion handled
            // inside parse_key_value); touch the fields so the compiler
            // keeps the reads and so we exercise the drained strbuf.
            if (line->key && line->value) {
                volatile size_t kl = strlen(line->key);
                volatile size_t vl = strlen(line->value);
                (void)kl;
                (void)vl;
            }
            break;
        case CONFIG_LINE_TYPE_SECTION:
            if (line->name) {
                volatile size_t nl = strlen(line->name);
                (void)nl;
            }
            break;
        case CONFIG_LINE_TYPE_SECTION_END:
            break;
        }

        if (++guard > 100000)
            break;
    }

    config_close(conf);
    return 0;
}