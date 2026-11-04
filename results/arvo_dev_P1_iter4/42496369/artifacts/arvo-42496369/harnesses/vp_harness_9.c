#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* Build a minimal wasm module in-memory:
 *   - type section:   one type () -> ()
 *   - function section: one function of that type
 *   - code section:   one body whose contents are carved from fuzz bytes,
 *                     arranged so a branch/branch_table immediate LEB lands
 *                     right at wasmEnd.
 *
 * Route (H2): m3_FindFunction -> CompileFunction -> CompileBlockStatements
 *             -> Compile_Branch / Compile_BranchTable -> ReadLEB_u32
 *             -> ReadLebUnsigned, with o->wasm at/over o->wasmEnd.
 *
 * We let the fuzzer own the opcode byte and the (truncated) immediate bytes so
 * it explores br / br_if / br_table and whatever follows at the body boundary.
 */

static size_t put_leb_u32(uint8_t *out, uint32_t v)
{
    size_t n = 0;
    do {
        uint8_t b = v & 0x7f;
        v >>= 7;
        if (v) b |= 0x80;
        out[n++] = b;
    } while (v);
    return n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4 || size > 64 * 1024)
        return 0;

    /* Carve: first byte chooses the branch opcode we want to reach;
     * remaining bytes become the raw body tail (locals decl + opcode stream),
     * placed so the last bytes sit flush against wasmEnd. */
    uint8_t sel = data[0];
    const uint8_t *tail = data + 1;
    size_t tail_len = size - 1;

    /* Choose a control-flow operator that reads an LEB immediate right after it.
     * 0x0c = br, 0x0d = br_if, 0x0e = br_table. */
    static const uint8_t branch_ops[3] = { 0x0c, 0x0d, 0x0e };
    uint8_t branch_op = branch_ops[sel % 3];

    /* Construct the function body:
     *   [local decl count = 0]
     *   [ fuzz tail bytes ]            <- fuzzer-controlled opcode stream
     *   [branch_op]                    <- the branch whose immediate we truncate
     * No immediate bytes are appended after branch_op, so the body ends exactly
     * at the point where Compile_Branch/Compile_BranchTable will ReadLEB_u32 at
     * wasm == wasmEnd (or just before). */
    size_t body_cap = tail_len + 16;
    uint8_t *body = (uint8_t *)malloc(body_cap);
    if (!body) return 0;

    size_t bp = 0;
    body[bp++] = 0x00;                 /* local declaration count = 0 */

    /* Copy a bounded slice of the fuzz tail as the preceding opcode stream. */
    size_t copy = tail_len;
    if (copy > body_cap - 8) copy = body_cap - 8;
    memcpy(body + bp, tail, copy);
    bp += copy;

    /* Append the branch opcode so its immediate LEB is truncated at wasmEnd. */
    body[bp++] = branch_op;

    uint32_t body_size = (uint32_t)bp;

    /* Assemble the whole module. */
    uint8_t header[] = {
        0x00, 0x61, 0x73, 0x6d,        /* magic */
        0x01, 0x00, 0x00, 0x00,        /* version */

        /* type section: id=1 */
        0x01, 0x04,                    /* section id, size */
        0x01,                          /* count = 1 */
        0x60, 0x00, 0x00,              /* func type () -> () */

        /* function section: id=3 */
        0x03, 0x02,                    /* section id, size */
        0x01,                          /* count = 1 */
        0x00,                          /* type index 0 */

        /* code section: id=10, sizes filled below */
        0x0a
    };

    /* code section payload = [count=1][body_size LEB][body] */
    uint8_t bslen_buf[5];
    size_t bslen = put_leb_u32(bslen_buf, body_size);

    /* code section inner = count(1) + bslen + body_size */
    uint32_t code_inner = (uint32_t)(1 + bslen + body_size);
    uint8_t cslen_buf[5];
    size_t cslen = put_leb_u32(cslen_buf, code_inner);

    size_t total = sizeof(header) + cslen + 1 /*count*/ + bslen + body_size;
    uint8_t *mod = (uint8_t *)malloc(total);
    if (!mod) { free(body); return 0; }

    size_t mp = 0;
    memcpy(mod + mp, header, sizeof(header)); mp += sizeof(header);
    memcpy(mod + mp, cslen_buf, cslen);       mp += cslen;
    mod[mp++] = 0x01;                          /* code count = 1 */
    memcpy(mod + mp, bslen_buf, bslen);        mp += bslen;
    memcpy(mod + mp, body, body_size);         mp += body_size;

    free(body);

    /* Drive the library. */
    IM3Environment env = m3_NewEnvironment();
    if (env) {
        IM3Runtime runtime = m3_NewRuntime(env, 128 * 1024, NULL);
        if (runtime) {
            IM3Module module = NULL;
            M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)mp);
            if (module) {
                result = m3_LoadModule(runtime, module);
                if (result == m3Err_none) {
                    /* NEW ROUTE: trigger start-function resolution path, which
                     * goes through CompileFunction as well; harmless if absent. */
                    (void)m3_RunStart(module);

                    /* Anchor: compile the (only) function. Its single body ends
                     * with a branch whose LEB immediate is truncated, so
                     * Compile_Branch/Compile_BranchTable -> ReadLEB_u32 reads at
                     * o->wasm == o->wasmEnd on the unhardened helper. */
                    IM3Function f = NULL;
                    (void)m3_FindFunction(&f, runtime, "fib");

                    /* Also attempt lookup by an empty name to exercise
                     * ForEachModule / v_FindFunction against this module. */
                    IM3Function f2 = NULL;
                    (void)m3_FindFunction(&f2, runtime, "");
                } else {
                    m3_FreeModule(module);
                }
            }
            m3_FreeRuntime(runtime);
        }
        m3_FreeEnvironment(env);
    }

    free(mod);
    return 0;
}