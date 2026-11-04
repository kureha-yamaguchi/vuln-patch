#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * H3: Compile_BranchTable sibling of the InitElements/ReadLebUnsigned crash.
 *
 * Route (new): LLVMFuzzerTestOneInput
 *   -> m3_ParseModule / m3_LoadModule
 *   -> m3_RunStart  (NOT in the accepted-harness call list as an entry into
 *                    CompileFunction; existing harnesses reach CompileFunction
 *                    only via m3_FindFunction)
 *   -> CompileFunction -> CompileBlockStatements -> Compile_BranchTable
 *   -> ReadLEB_u32 -> ReadLebUnsigned
 *
 * The code body ends with a br_table (0x0E) opcode whose targetCount LEB and
 * per-target LEBs are carved directly from the fuzz bytes and spliced into the
 * code section at its tail. A large/truncated targetCount drives repeated
 * unguarded LEB reads walking o->wasm towards (and past) o->wasmEnd.
 *
 * We give libFuzzer full control over the branch-table immediates and over the
 * code-section length field so it can create truncation / stale-window cases.
 */

static void init_once(void) { /* wasm3 needs no global init */ }

/* append a single byte */
static size_t putb(uint8_t *buf, size_t n, uint8_t b) {
    buf[n] = b;
    return n + 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    (void)init_once;

    if (size < 8 || size > 256 * 1024) {
        return 0;
    }

    /*
     * Carve control fields:
     *   byte 0        : code-body length fudge (signed-ish adjustment of the
     *                   declared body size vs real size -> truncated windows)
     *   byte 1..      : raw bytes used as the br_table immediates
     *                   (targetCount LEB + target LEBs), spliced verbatim so
     *                   the fuzzer owns these LEBs completely.
     */
    uint8_t len_fudge = data[0];
    const uint8_t *imm = data + 1;
    size_t imm_len = size - 1;

    /* Cap the immediate payload so the module stays small and fast. */
    if (imm_len > 1024) imm_len = 1024;

    /*
     * Build the module. Layout:
     *   magic + version
     *   type section   (1 type: () -> ())
     *   function section (1 func, type 0)
     *   start section  (func 0)  -> drives CompileFunction via m3_RunStart
     *   code section   (1 body)
     *
     * Code body:
     *   local decl count = 0
     *   0x0E (br_table) <fuzzer immediates...>
     *   0x0B (end)
     */

    uint8_t mod[2048];
    size_t n = 0;

    /* magic + version */
    n = putb(mod, n, 0x00); n = putb(mod, n, 0x61); n = putb(mod, n, 0x73); n = putb(mod, n, 0x6d);
    n = putb(mod, n, 0x01); n = putb(mod, n, 0x00); n = putb(mod, n, 0x00); n = putb(mod, n, 0x00);

    /* type section: id=1, size=4: count=1, form=0x60, params=0, results=0 */
    n = putb(mod, n, 0x01); /* section id */
    n = putb(mod, n, 0x04); /* section size */
    n = putb(mod, n, 0x01); /* num types */
    n = putb(mod, n, 0x60); /* func form */
    n = putb(mod, n, 0x00); /* param count */
    n = putb(mod, n, 0x00); /* result count */

    /* function section: id=3, size=2: count=1, typeidx=0 */
    n = putb(mod, n, 0x03);
    n = putb(mod, n, 0x02);
    n = putb(mod, n, 0x01);
    n = putb(mod, n, 0x00);

    /* start section: id=8, size=1: funcidx=0 */
    n = putb(mod, n, 0x08);
    n = putb(mod, n, 0x01);
    n = putb(mod, n, 0x00);

    /*
     * Code section: id=10.
     * We assemble the body first, then the body-size LEB, then the
     * section-size LEB.
     *
     * body = [local_decl_count=0][0x0E][imm...][0x0B]
     *
     * To create truncated-window / stale-bound siblings, the declared body
     * size can be perturbed by len_fudge so wasmEnd lands short of / past the
     * real br_table immediates.
     */

    /* temp buffer for body */
    uint8_t body[1200];
    size_t bn = 0;
    bn = putb(body, bn, 0x00); /* local decl count */
    bn = putb(body, bn, 0x0E); /* br_table opcode */
    if (imm_len > 0) {
        if (bn + imm_len > sizeof(body) - 1) {
            imm_len = sizeof(body) - 1 - bn;
        }
        memcpy(body + bn, imm, imm_len);
        bn += imm_len;
    }
    bn = putb(body, bn, 0x0B); /* end opcode */

    /*
     * Declared body size: real size, optionally reduced so the parser sets
     * wasmEnd before the true end of the immediates (fuzzer-controlled
     * truncation). We keep it a single-byte LEB (<128) for simplicity; clamp
     * body so it fits.
     */
    size_t real_body = bn;
    if (real_body > 127) real_body = 127; /* keep 1-byte LEB */
    size_t declared_body = real_body;

    /* apply fudge: subtract (len_fudge & 0x3F) but never below 1 */
    {
        size_t cut = (size_t)(len_fudge & 0x3F);
        if (cut < declared_body) declared_body -= cut; else declared_body = 1;
    }

    /* section payload = [func_count=1][body_size LEB][body bytes...] */
    /* body bytes emitted = real_body (what we physically place) */
    size_t phys_body = real_body;
    size_t sec_payload = 1 /*count*/ + 1 /*body_size leb*/ + phys_body;
    if (sec_payload > 127) {
        /* keep section size a single-byte LEB; clamp body */
        size_t overflow = sec_payload - 127;
        if (overflow < phys_body) {
            phys_body -= overflow;
            sec_payload = 1 + 1 + phys_body;
        } else {
            return 0;
        }
    }

    /* ensure room */
    if (n + 2 + sec_payload > sizeof(mod)) {
        return 0;
    }

    n = putb(mod, n, 0x0A);               /* code section id */
    n = putb(mod, n, (uint8_t)sec_payload);
    n = putb(mod, n, 0x01);               /* func count */
    n = putb(mod, n, (uint8_t)declared_body); /* declared body size (may be truncated) */
    memcpy(mod + n, body, phys_body);
    n += phys_body;

    /* Now run the module. */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result result = m3_ParseModule(env, &module, mod, (uint32_t)n);
    if (module) {
        result = m3_LoadModule(runtime, module);
        if (result == m3Err_none) {
            /*
             * New route: drive compilation via m3_RunStart, which compiles the
             * start function (index 0) -> CompileFunction -> br_table ->
             * Compile_BranchTable -> unguarded LEB reader.
             */
            (void)m3_RunStart(module);

            /* Also exercise the classic entry as a secondary path on survivors. */
            IM3Function f = NULL;
            (void)m3_FindFunction(&f, runtime, "start");
        } else {
            m3_FreeModule(module);
        }
    }

    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}