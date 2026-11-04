#include <stdint.h>
#include <stddef.h>

#include "wasm3.h"

/*
 * H6: Compile_CallIndirect.
 *
 * Root cause: ReadLEB_u32 (and ReadLEB_i7) advance/deref o->wasm against
 * o->wasmEnd with only the loose ptr<i_end guard. Compile_CallIndirect
 * reads a typeIndex via ReadLEB_u32 and a reserved byte via ReadLEB_i7 off
 * the function code span mid-compilation. If that span is empty / mis-sized
 * at the point the 0x11 opcode is dispatched, the LEB read walks off.
 *
 * We build a module whose function body ends in a call_indirect (0x11)
 * opcode with a truncated / fuzzer-controlled type index, so compilation
 * dispatches into Compile_CallIndirect with wasm==wasmEnd (or close to it).
 *
 * New route into the region vs. the accepted set: we drive compilation
 * through m3_RunStart (via a declared start function) in addition to
 * m3_FindFunction, exercising the m3_RunStart -> CompileFunction edge that
 * no accepted harness calls.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* We splice some fuzz bytes into the code body; need a little payload. */
    if (size < 4 || size > 128 * 1024)
        return 0;

    /* Carve a few control bytes from the front of the fuzz input; the rest
     * becomes the tail of the function body after the call_indirect opcode. */
    uint8_t ctl0 = data[0];                /* goes into type index LEB byte  */
    uint8_t ctl1 = data[1];                /* goes into reserved LEB byte    */
    const uint8_t *tail = data + 2;
    size_t tailLen = size - 2;

    /* Cap the spliced tail so the container stays small and fast. */
    if (tailLen > 64)
        tailLen = 64;

    /*
     * Assemble a minimal but valid-enough wasm container:
     *   - magic + version
     *   - Type section (id 1): one type () -> ()
     *   - Function section (id 3): one function using type 0
     *   - Table section (id 4): a funcref table (so call_indirect is plausible)
     *   - Start section (id 8): start = function 0  (drives m3_RunStart)
     *   - Code section (id 10): one body:
     *        local decl count = 0
     *        0x11 (call_indirect)  <typeIndex LEB> <reserved LEB> <fuzz tail>
     *
     * The call_indirect's type index / reserved byte come from the fuzzer and
     * are NOT clamped, and the body is deliberately short so that the LEB
     * reads inside Compile_CallIndirect run against a span that may already be
     * exhausted.
     */

    uint8_t buf[256];
    size_t n = 0;

    /* magic + version */
    buf[n++] = 0x00; buf[n++] = 0x61; buf[n++] = 0x73; buf[n++] = 0x6d;
    buf[n++] = 0x01; buf[n++] = 0x00; buf[n++] = 0x00; buf[n++] = 0x00;

    /* Type section: id 1, len 4, count 1, type 0x60 () -> () */
    buf[n++] = 0x01;        /* section id */
    buf[n++] = 0x04;        /* section len */
    buf[n++] = 0x01;        /* num types */
    buf[n++] = 0x60;        /* func form */
    buf[n++] = 0x00;        /* num params */
    buf[n++] = 0x00;        /* num results */

    /* Function section: id 3, len 2, count 1, type idx 0 */
    buf[n++] = 0x03;
    buf[n++] = 0x02;
    buf[n++] = 0x01;
    buf[n++] = 0x00;

    /* Table section: id 4, len 4, count 1, elem_type 0x70 (funcref),
       limits flag 0, min 1 */
    buf[n++] = 0x04;
    buf[n++] = 0x04;
    buf[n++] = 0x01;
    buf[n++] = 0x70;
    buf[n++] = 0x00;
    buf[n++] = 0x01;

    /* Start section: id 8, len 1, func idx 0 -> drives m3_RunStart path */
    buf[n++] = 0x08;
    buf[n++] = 0x01;
    buf[n++] = 0x00;

    /*
     * Code section: id 10.
     * Body = [ local_decl_count=0, 0x11, ctl0, ctl1, <tail...> ]
     * We then record the body size and section size.
     *
     * We write into a temporary region of buf starting after the code header,
     * computing lengths as we go.
     */
    buf[n++] = 0x0a;                    /* code section id */

    /* Reserve a spot for section length (1-byte LEB, keep body small). */
    size_t secLenPos = n;
    buf[n++] = 0x00;                    /* placeholder, patched below */

    size_t secStart = n;

    buf[n++] = 0x01;                   /* num function bodies */

    /* Reserve a spot for body size (1-byte LEB). */
    size_t bodyLenPos = n;
    buf[n++] = 0x00;                   /* placeholder */

    size_t bodyStart = n;

    buf[n++] = 0x00;                   /* local decl count = 0 */
    buf[n++] = 0x11;                   /* call_indirect opcode */
    buf[n++] = ctl0;                   /* fuzzer-owned type index LEB byte */
    buf[n++] = ctl1;                   /* fuzzer-owned reserved LEB byte   */

    /* Splice fuzzer tail, bounded so total stays inside buf. */
    for (size_t i = 0; i < tailLen && n < sizeof(buf) - 2; ++i)
        buf[n++] = tail[i];

    size_t bodyLen = n - bodyStart;
    size_t secLen  = n - secStart;

    /* Our construction keeps both lengths < 128, so single-byte LEB is valid. */
    if (bodyLen > 0x7f || secLen > 0x7f)
        return 0;

    buf[bodyLenPos] = (uint8_t) bodyLen;
    buf[secLenPos]  = (uint8_t) secLen;

    size_t totalLen = n;

    /* ---- Drive the real API, same bytes-to-API mapping as reference. ---- */

    IM3Environment env = m3_NewEnvironment();
    if (!env)
        return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 128, NULL);
    if (runtime) {
        IM3Module module = NULL;
        M3Result result = m3_ParseModule(env, &module, buf, totalLen);
        if (module) {
            result = m3_LoadModule(runtime, module);
            if (result == m3Err_none) {
                /*
                 * New route: compile the start function explicitly via
                 * m3_RunStart (edge m3_RunStart -> CompileFunction), which no
                 * accepted harness exercises. This drives Compile_CallIndirect
                 * on the fuzzer-shaped body.
                 */
                m3_RunStart(module);

                /* Also drive the PoC's own entry to reach CompileFunction
                 * along the m3_FindFunction path for any other named func. */
                IM3Function f = NULL;
                m3_FindFunction(&f, runtime, "fib");
                (void) f;
            } else {
                m3_FreeModule(module);
            }
        }
        m3_FreeRuntime(runtime);
    }
    m3_FreeEnvironment(env);

    return 0;
}