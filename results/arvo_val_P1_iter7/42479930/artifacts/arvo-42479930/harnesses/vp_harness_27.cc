#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"
}

/* Forward declarations only — do NOT redefine the project's own structs/types.
 * These match the real signatures seen in the project's config headers. */
struct config;
struct config_line;

extern "C" {
struct config *config_open_for_fuzzing(const uint8_t *data, size_t len);
const struct config_line *config_read_line(struct config *conf);
void config_close(struct config *conf);
}

/*
 * H9: drive the config parser (lwan-config.c) rather than the template parser.
 *
 * parse_key_value() handles the `key = ${VAR:default}` environment-variable
 * default syntax.  Like the template parser's post_process_template, it trusts
 * the lexer sequence to be complete and well paired at EOF: after seeing a
 * LEXEME_VARIABLE_DEFAULT it calls lex_next() again and trusts the next lexeme
 * to exist and be a LEXEME_STRING.  Truncated / malformed `${X:` style input
 * exercises that assumption.  This is the parallel site to the crash's root
 * cause, reached through a *different public entry point* (config_open_for_fuzzing
 * / config_read_line) that the anchored template route never touches.
 *
 * The fuzzer owns all bytes.  We build a small config container around the
 * raw bytes so that the parser starts inside the key=value / env-default
 * dialect, then splice the fuzz bytes into the value field.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* ---- Route A: raw fuzz bytes straight into the config parser ----
     * Mutations of the PoC that happen to look like config text reach
     * parse_key_value / lex_next directly. */
    {
        struct config *conf = config_open_for_fuzzing(data, size);
        if (conf) {
            int guard = 0;
            while (config_read_line(conf) != nullptr && guard++ < 100000)
                ;
            config_close(conf);
        }
    }

    /* ---- Route B: wrap the fuzz bytes inside the env-var default dialect ----
     * Emit a fixed `key = ${` header and splice the fuzz bytes into the
     * variable-name / default-value field, so the parser is forced down the
     * LEXEME_VARIABLE_DEFAULT path (the assignment's stated site) even when the
     * raw bytes alone would not take that branch.  The fuzzer controls the
     * body; we deliberately leave the closing brace / default value possibly
     * truncated so `${X:` and `${VAR:default} ${` style inputs are reachable. */
    {
        /* header: "k = ${"  then fuzz bytes  then a trailing newline. */
        static const char hdr[] = "k = ${";
        size_t hlen = sizeof(hdr) - 1;
        size_t total = hlen + size + 1; /* + '\n' */
        uint8_t *buf = static_cast<uint8_t *>(malloc(total));
        if (buf) {
            memcpy(buf, hdr, hlen);
            memcpy(buf + hlen, data, size);
            buf[hlen + size] = '\n';

            struct config *conf = config_open_for_fuzzing(buf, total);
            if (conf) {
                int guard = 0;
                while (config_read_line(conf) != nullptr && guard++ < 100000)
                    ;
                config_close(conf);
            }
            free(buf);
        }
    }

    /* ---- Route C: nested-section + env-default mix ----
     * Open a section and place an env-default assignment inside it, so the
     * section bracket pairing and the key=value env-default draining run
     * together (parse_config / parse_key_value interplay at EOF). */
    {
        static const char pre[]  = "sec {\n  v = ${VAR:";
        static const char post[] = "\n";
        size_t plen = sizeof(pre) - 1;
        size_t qlen = sizeof(post) - 1;
        size_t total = plen + size + qlen;
        uint8_t *buf = static_cast<uint8_t *>(malloc(total));
        if (buf) {
            memcpy(buf, pre, plen);
            memcpy(buf + plen, data, size);
            memcpy(buf + plen + size, post, qlen);

            struct config *conf = config_open_for_fuzzing(buf, total);
            if (conf) {
                int guard = 0;
                while (config_read_line(conf) != nullptr && guard++ < 100000)
                    ;
                config_close(conf);
            }
            free(buf);
        }
    }

    return 0;
}