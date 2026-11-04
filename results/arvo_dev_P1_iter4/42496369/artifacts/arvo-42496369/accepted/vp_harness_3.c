#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H4: Parse_InitExpr.
 *
 * We construct a wasm module whose GLOBAL section (id 6) carries one global
 * whose init expression is a const opcode with a fuzzer-controlled, possibly
 * truncated LEB operand and NO terminating `end` byte before the section
 * boundary. During m3_ParseModule, the global section parser calls
 * Parse_InitExpr, which feeds this truncated expression into
 * CompileBlockStatements in expression-evaluation mode (o->function == NULL),
 * driving the same ReadLEB_u32 -> ReadLebUnsigned family over a bytes/end pair
 * taken from the init expression. If the bounds pair is left stale by the
 * truncated body, the LEB reader dereferences past the end.
 *
 * The fuzzer owns the init-expr bytes (const opcode + operand). We splice them
 * into the section field that matters and emit fixed container bytes so the
 * library starts inside the right dialect.
 */

static void build_u(uint8_t *buf, size_t *len, uint8_t b)
{
    buf[(*len)++] = b;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4 || size > 64 * 1024)
        return 0;

    /* Carve the controlling fields from the fuzz input:
     *  - globalType: the value-type byte (0x7f i32 / 0x7e i64 / 0x7d f32 / 0x7c f64)
     *  - mutability byte
     *  - the init-expr payload (const opcode + operand), fuzzer-owned, length-varying
     */
    uint8_t valtype = data[0];          /* fuzzer may pick wrong/right type */
    uint8_t mutbyte = data[1];          /* mutability flag */
    const uint8_t *expr = data + 2;
    size_t expr_len = size - 2;

    /* Keep the init-expr body bounded so each run is fast. */
    if (expr_len > 4096)
        expr_len = 4096;

    /* Assemble the module. */
    static uint8_t mod[70000];
    size_t n = 0;

    /* magic + version */
    build_u(mod, &n, 0x00); build_u(mod, &n, 0x61);
    build_u(mod, &n, 0x73); build_u(mod, &n, 0x6d);
    build_u(mod, &n, 0x01); build_u(mod, &n, 0x00);
    build_u(mod, &n, 0x00); build_u(mod, &n, 0x00);

    /* Global section (id 6).
     * section payload:
     *   count (LEB) = 1
     *   global 0: valtype, mut, <init expr bytes...>
     * The init expr is deliberately NOT terminated with an `end` byte here;
     * the fuzzer owns `expr` and may truncate the const operand.
     */
    {
        /* Build payload into a temp then prefix with LEB size. */
        static uint8_t payload[70000];
        size_t p = 0;

        payload[p++] = 0x01;        /* one global */
        payload[p++] = valtype;     /* value type (fuzzed) */
        payload[p++] = mutbyte;     /* mutability (fuzzed) */

        /* splice the fuzzer-owned init-expr bytes verbatim */
        for (size_t i = 0; i < expr_len && p < sizeof(payload); ++i)
            payload[p++] = expr[i];

        /* emit section id */
        build_u(mod, &n, 0x06);

        /* emit section size as unsigned LEB128 */
        {
            size_t s = p;
            do {
                uint8_t b = (uint8_t)(s & 0x7f);
                s >>= 7;
                if (s) b |= 0x80;
                mod[n++] = b;
            } while (s);
        }

        /* emit payload */
        for (size_t i = 0; i < p && n < sizeof(mod); ++i)
            mod[n++] = payload[i];
    }

    if (n < 8)
        return 0;

    /* Drive the parse. Parse_InitExpr is invoked for the global section here. */
    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)n);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == NULL) {
            /* New route: exercise the start-function path, which can also
             * re-enter CompileFunction over module-owned bounds. */
            (void)m3_RunStart(module);

            /* Keep the anchored compile path available on the fixed build. */
            IM3Function f = NULL;
            (void)m3_FindFunction(&f, runtime, "fib");
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}