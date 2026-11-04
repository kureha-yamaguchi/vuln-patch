#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H5: Compile_Branch
 *
 * Root cause: ReadLEB_u32 on o->wasm/o->wasmEnd with no re-check that each
 * decode stays before o->wasmEnd. Compile_Branch reads a branch depth LEB
 * from the function-body cursor. If the body ends right after a br/br_if
 * opcode, or carries a multi-byte continuation LEB that runs past wasmEnd,
 * the cursor assumption in ReadLebUnsigned is tested.
 *
 * We build the module container ourselves (magic/version + Type/Function/
 * Export/Code sections) so the fuzzer starts inside the right dialect, and
 * splice the fuzz bytes into the code body where the branch opcode + depth
 * LEB live. Then we drive it through m3_FindFunction (compile) and also open
 * a new route via m3_RunStart.
 */

static void put_byte(uint8_t **p, uint8_t v) { *(*p)++ = v; }

/* Emit a single-byte-or-more raw LEB section-size placeholder region helper:
 * we just use direct lengths that fit in one LEB byte (<128) for the fixed
 * parts, and let the fuzzer own the code-body contents. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) return 0;
    if (size > 64 * 1024) return 0;

    /* Carve: first byte selects branch opcode flavor, rest is the body tail. */
    uint8_t branch_sel = data[0];
    const uint8_t *body_fuzz = data + 1;
    size_t body_fuzz_len = size - 1;

    /* Cap body so total module stays modest. */
    if (body_fuzz_len > 4096) body_fuzz_len = 4096;

    /* Choose the branch opcode: 0x0c = br, 0x0d = br_if.
     * br_if consumes an i32 from the stack, so for that path we prepend an
     * i32.const to keep the type stack from erroring out before the depth
     * LEB is read. */
    uint8_t branch_op = (branch_sel & 1) ? 0x0d : 0x0c;

    /* ---- Build the function body ----
     * body = [ optional i32.const 0 for br_if ] + branch_op + <fuzz depth LEB
     *          bytes and whatever follows>
     * The fuzzer owns the depth LEB and the trailing bytes, so it can make
     * the body end abruptly after the branch opcode (depth decode hits
     * wasmEnd) or feed a long continuation LEB. */
    uint8_t body[4096 + 16];
    uint8_t *bp = body;

    if (branch_op == 0x0d) {
        /* i32.const 0  (0x41 0x00) so there's a condition value on the stack */
        put_byte(&bp, 0x41);
        put_byte(&bp, 0x00);
    }
    put_byte(&bp, branch_op);

    size_t avail = sizeof(body) - (size_t)(bp - body);
    size_t copy = body_fuzz_len < avail ? body_fuzz_len : avail;
    memcpy(bp, body_fuzz, copy);
    bp += copy;

    size_t body_len = (size_t)(bp - body);
    if (body_len > 120) body_len = 120; /* keep code-section size LEB single byte-ish */

    /* ---- Assemble the full module ----
     * Type section:    one type () -> () : 0x60 0x00 0x00
     * Function section: one function, type index 0
     * Export section:  export function 0 as "f"
     * Code section:    one code entry: local-decl count 0 + body
     */
    uint8_t mod[8192];
    uint8_t *m = mod;

    /* magic + version */
    static const uint8_t header[8] = {0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00};
    memcpy(m, header, 8); m += 8;

    /* Type section (id 1) */
    put_byte(&m, 0x01);           /* section id */
    put_byte(&m, 0x04);           /* section size */
    put_byte(&m, 0x01);           /* num types */
    put_byte(&m, 0x60);           /* func */
    put_byte(&m, 0x00);           /* num params */
    put_byte(&m, 0x00);           /* num results */

    /* Function section (id 3) */
    put_byte(&m, 0x03);           /* section id */
    put_byte(&m, 0x02);           /* section size */
    put_byte(&m, 0x01);           /* num functions */
    put_byte(&m, 0x00);           /* type index 0 */

    /* Export section (id 7): export "f" -> func 0 */
    put_byte(&m, 0x07);           /* section id */
    put_byte(&m, 0x05);           /* section size: 1 + (1+1) + 1 + 1 */
    put_byte(&m, 0x01);           /* num exports */
    put_byte(&m, 0x01);           /* name length */
    put_byte(&m, 'f');            /* name */
    put_byte(&m, 0x00);           /* export kind: func */
    put_byte(&m, 0x00);           /* func index 0 */

    /* Code section (id 10) */
    /* code entry = [body_size_leb][local_decl_count=0][body...]
     * code-entry content length = 1 (local decl count) + body_len */
    uint32_t entry_content = (uint32_t)(1 + body_len);
    /* section size = 1 (num funcs) + leb(entry_content) + entry_content.
       Keep entry_content < 128 so its LEB is a single byte. */
    if (entry_content > 127) {
        body_len = 120;
        entry_content = (uint32_t)(1 + body_len);
    }
    uint32_t sec_size = (uint32_t)(1 + 1 + entry_content);

    put_byte(&m, 0x0a);                 /* section id: code */
    put_byte(&m, (uint8_t)sec_size);    /* section size (<128) */
    put_byte(&m, 0x01);                 /* num function bodies */
    put_byte(&m, (uint8_t)entry_content);/* body size */
    put_byte(&m, 0x00);                 /* local decl count 0 */
    memcpy(m, body, body_len); m += body_len;

    size_t mod_len = (size_t)(m - mod);

    /* ---- Drive the real API ---- */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)mod_len);

    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /* Route into Compile_Branch via CompileFunction. */
            IM3Function f = NULL;
            result = m3_FindFunction(&f, runtime, "f");

            /* New route: drive the loaded module through m3_RunStart as well,
             * which can compile/run the start function and re-enter the
             * compiler region along a different public entry path. */
            (void)m3_RunStart(module);
            (void)f;
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}