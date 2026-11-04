#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

extern "C" {
#include "lwan.h"
#include "lwan-template.h"

/* Public config parsing API used by the lwan-config.c parser (parse_key_value
 * is reached by driving config lines through config_read_line). These are
 * declared in the project's config header; declare the entry points we call
 * so we don't collide with the real struct/enum definitions. */
struct config;
struct config_line;

struct config *config_open_for_fuzzing(const uint8_t *data, size_t len);
const struct config_line *config_read_line(struct config *conf);
void config_close(struct config *conf);
}

/*
 * H9: parse_key_value in src/lib/lwan-config.c.
 *
 * Root cause: the config parser (parallel to the template parser) trusts the
 * lexer sequence to be complete and well paired at EOF. parse_key_value drains
 * the lexeme ring buffer, then for LEXEME_VARIABLE_DEFAULT calls lex_next again
 * and trusts the next lexeme to exist and be a string. We feed config bytes so
 * the environment-variable default syntax `${VAR:default}` is exercised with
 * truncated / malformed tails, so the "next lexeme exists and is well formed"
 * assumption is violated.
 *
 * We carve the fuzz bytes into a config buffer seeded with a key and the
 * ${...} default syntax, then drive config_read_line to completion, which runs
 * the lexer state machine (including parse_key_value) over our bytes.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Build the variant container: a config line of the form
     *   <carved_key> = ${<carved_var>:<carved_default>...
     * Splice fuzz bytes into the var/default fields and let the fuzzer own the
     * truncation (a missing closing brace, missing default, etc.).
     */

    /* First byte selects how we shape the ${...} tail so the fuzzer can reach
     * the different trust points in parse_key_value. */
    uint8_t mode = size ? data[0] : 0;
    const uint8_t *payload = size ? data + 1 : data;
    size_t plen = size ? size - 1 : 0;

    /* Assemble the config text. */
    static const char *prefixes[] = {
        "k = ${",       /* default-value path: lex_next for the default */
        "a b c = ${",   /* multi-lexeme key, same default path */
        "x = ${HOME:",  /* known env var, carved default tail */
        "y = $",        /* truncated simple variable */
        "z = ${",       /* plain var-default with carved var + possible EOF */
    };
    const char *prefix = prefixes[mode % (sizeof(prefixes) / sizeof(prefixes[0]))];
    size_t prelen = strlen(prefix);

    size_t total = prelen + plen + 2; /* room for trailing newline + NUL */
    char *buf = (char *)malloc(total);
    if (!buf)
        return 0;

    size_t off = 0;
    memcpy(buf + off, prefix, prelen);
    off += prelen;
    if (plen) {
        memcpy(buf + off, payload, plen);
        off += plen;
    }
    buf[off++] = '\n';
    /* config_open_for_fuzzing takes an explicit length, so no NUL needed, but
     * keep one for safety. */
    buf[off] = '\0';

    struct config *conf = config_open_for_fuzzing((const uint8_t *)buf, off);
    if (conf) {
        unsigned long guard = 0;
        const struct config_line *line;
        while ((line = config_read_line(conf)) != nullptr) {
            if (++guard > 100000)
                break;
            (void)line;
        }
        config_close(conf);
    }

    free(buf);
    return 0;
}