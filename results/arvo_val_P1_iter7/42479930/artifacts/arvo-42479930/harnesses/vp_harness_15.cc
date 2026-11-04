#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"

/* Config parser public-for-fuzzing API (declared in lwan's config header,
 * reachable through lwan.h in this build; prototypes mirror the reference
 * harness set which already calls these). */
struct config;
struct config_line {
    enum {
        CONFIG_LINE_TYPE_LINE,
        CONFIG_LINE_TYPE_SECTION,
        CONFIG_LINE_TYPE_SECTION_END,
    } type;
    const char *key;
    const char *value;
};

struct config *config_open_for_fuzzing(const uint8_t *data, size_t len);
bool config_read_line(struct config *conf, struct config_line *cl);
void config_close(struct config *conf);
}

/*
 * H9 route: parse_key_value / config lexer environment-variable-default path.
 *
 * The config parser shares the lexer/state-machine design of the template
 * parser (lex_next loop, state functions). parse_key_value drains the lexeme
 * ring buffer joining keys, then on LEXEME_VARIABLE_DEFAULT calls lex_next
 * again and *trusts* the next lexeme to exist and be a string -- the same
 * "the lexer sequence is complete and well paired at EOF" assumption that
 * post_process_template made for section open/close chunks.
 *
 * We shape the fuzz bytes into config key=value text with ${VAR:default}
 * constructs so the fuzzer starts inside that dialect. The fuzzer owns all
 * bytes after the tiny header we splice in; mutations of the PoC flow in as
 * the payload.
 */

static void drive_config(const uint8_t *buf, size_t len)
{
    struct config *conf = config_open_for_fuzzing(buf, len);
    if (!conf)
        return;

    struct config_line line;
    /* Walk the whole config: this drives parse_key_value / the ${VAR:...}
     * default-value branch and the section bracket pairing. */
    unsigned int sections_open = 0;
    unsigned int guard = 0;
    while (config_read_line(conf, &line)) {
        if (++guard > 100000u)
            break;

        switch (line.type) {
        case CONFIG_LINE_TYPE_SECTION:
            sections_open++;
            break;
        case CONFIG_LINE_TYPE_SECTION_END:
            /* Oracle: a SECTION_END emitted while no section is open is the
             * config-side analogue of a closer without a matching opener --
             * exactly the "opener/closer agree" invariant the template bug
             * violated. Any correct parser must not report an unmatched end
             * as a valid line. */
            if (sections_open == 0) {
                fprintf(stderr,
                        "[oracle:config-unmatched-section-end] "
                        "SECTION_END with no open section\n");
                std::abort();
            }
            sections_open--;
            break;
        case CONFIG_LINE_TYPE_LINE:
            break;
        }
    }

    config_close(conf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* --- Route A: config key=value with env-var default syntax (H9) ---
     *
     * Build the container in the harness: prepend a well-formed config
     * key=value prefix that forces the lexer into the value-with-default
     * branch, then splice the fuzz bytes into the field that matters (the
     * variable name / default value / trailing tokens). This starts the
     * fuzzer inside the right dialect instead of making it rediscover it.
     */
    {
        /* Carve a small selector byte to vary which malformed shape we emit,
         * giving libFuzzer several ways to violate the pairing assumption. */
        uint8_t selector = size ? data[0] : 0;
        const uint8_t *payload = size ? data + 1 : data;
        size_t plen = size ? size - 1 : 0;

        /* Fixed prefix makes the parser take the key=value / ${...} branch. */
        static const char pfx0[] = "k = ${HOME:";   /* needs a string default */
        static const char pfx1[] = "a b c = ${";    /* multi-key join + var   */
        static const char pfx2[] = "k = ${X:";      /* truncation prone       */
        static const char pfx3[] = "key = value ${"; /* trailing open var     */

        const char *pfx;
        size_t pfxlen;
        switch (selector & 3) {
        case 0: pfx = pfx0; pfxlen = sizeof(pfx0) - 1; break;
        case 1: pfx = pfx1; pfxlen = sizeof(pfx1) - 1; break;
        case 2: pfx = pfx2; pfxlen = sizeof(pfx2) - 1; break;
        default: pfx = pfx3; pfxlen = sizeof(pfx3) - 1; break;
        }

        size_t cap = pfxlen + plen + 2;
        uint8_t *cfg = (uint8_t *)malloc(cap);
        if (cfg) {
            memcpy(cfg, pfx, pfxlen);
            if (plen)
                memcpy(cfg + pfxlen, payload, plen);
            /* Terminate with a newline so the lexer sees a line boundary;
             * do NOT clamp the fuzzed bytes to anything "safe". */
            cfg[pfxlen + plen] = '\n';
            drive_config(cfg, pfxlen + plen + 1);
            free(cfg);
        }
    }

    /* --- Route B: also drive the raw bytes as config, unmodified ---
     * Keeps the PoC bytes meaningful as config too, and lets mutations
     * explore the bare lexer sequence. */
    if (size)
        drive_config(data, size);

    return 0;
}