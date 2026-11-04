#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"

/* Public loader entry (declared the same way the reference harness does). */
extern "C" WASMModuleCommon *
wasm_runtime_load(uint8_t *buf, uint32_t size, char *error_buf,
                  uint32_t error_buf_size);

/*
 * H2: load_function_section ref-type local branch (WASM_ENABLE_GC build).
 *
 * We assemble a GC-capable wasm module container in the harness:
 *   - \0asm + version 1 header
 *   - a type section declaring one function signature
 *   - a function section declaring one function of that type
 *   - a code section whose single body has a TRUNCATED body-size LEB and a
 *     local declaration that uses a reference value type (0x6b/0x6c...) which
 *     in the GC build triggers an extra heap-type LEB read bounded by the
 *     code-section end rather than the per-function body end.
 *
 * The fuzzer OWNS the controlling fields: the body-size byte, the local run
 * count, the ref value-type byte, and the heap-type bytes. We do NOT clamp
 * them to safe values — the whole point is to let the body-size / count /
 * type disagree with the actual content so the over-read fires.
 *
 * Ownership: wasm_runtime_load copies/parses from the passed buffer and does
 * not take ownership of it; we free it ourselves after unload.
 */

static void
emit_u8(uint8_t **p, uint8_t v)
{
    *(*p)++ = v;
}

static void
emit_bytes(uint8_t **p, const uint8_t *src, size_t n)
{
    memcpy(*p, src, n);
    *p += n;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* One-time runtime init. */
    static bool inited = false;
    if (!inited) {
        if (!wasm_runtime_init())
            return 0;
        inited = true;
    }

    /*
     * Carve controlling fields from the fuzz bytes. We need a handful of
     * bytes to drive the interesting fields; the rest becomes the trailing
     * payload of the code body (opcodes / heap-type indices read past the
     * truncated body).
     */
    if (size < 6)
        return 0;

    const uint8_t body_size_byte = data[0]; /* truncated per-function body size LEB */
    const uint8_t local_decl_cnt = data[1]; /* local declaration count */
    const uint8_t run_count_byte = data[2]; /* locals in the first run */
    const uint8_t ref_type_byte = data[3];  /* ref value type (0x6b/0x6c/0x63/0x64...) */
    const uint8_t heaptype_lead = data[4];  /* first byte of the heap-type LEB */

    const uint8_t *payload = data + 5;
    size_t payload_len = size - 5;

    /*
     * Build the module. Compute a generous upper bound for the total size so
     * malloc is sized to exactly the bytes we will write — this way any read
     * past the end is a true heap-buffer-overflow in the library, never a
     * container annotation artefact.
     *
     * Layout (fixed scaffold + fuzz-controlled code body):
     *
     *   header       : 8 bytes
     *   type section : id(1) size(1) count(1) form(1) nparams(1) ptype(1)
     *                  nresults(1)                         = 7 bytes
     *   func section : id(1) size(1) count(1) typeidx(1)   = 4 bytes
     *   code section : id(1) size(1) count(1) + body
     *     body       : body_size_byte(1) local_decl_cnt(1)
     *                  run_count_byte(1) ref_type_byte(1)
     *                  heaptype_lead(1) + payload
     */
    size_t body_len = 5 + payload_len;
    size_t total =
        8                    /* header */
        + 7                  /* type section */
        + 4                  /* func section */
        + 3 + body_len;      /* code section header + body */

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf)
        return 0;

    uint8_t *p = buf;

    /* ---- header ---- */
    emit_u8(&p, 0x00);
    emit_u8(&p, 0x61);
    emit_u8(&p, 0x73);
    emit_u8(&p, 0x6d);
    emit_u8(&p, 0x01);
    emit_u8(&p, 0x00);
    emit_u8(&p, 0x00);
    emit_u8(&p, 0x00);

    /* ---- type section (id 1) ---- */
    emit_u8(&p, 0x01);       /* section id */
    emit_u8(&p, 0x05);       /* section size = 5 */
    emit_u8(&p, 0x01);       /* one type */
    emit_u8(&p, 0x60);       /* func form */
    emit_u8(&p, 0x01);       /* 1 param */
    emit_u8(&p, 0x7d);       /* f32 param (valid MVP type to keep sig well-formed) */
    emit_u8(&p, 0x00);       /* 0 results */

    /* ---- function section (id 3) ---- */
    emit_u8(&p, 0x03);       /* section id */
    emit_u8(&p, 0x02);       /* section size = 2 */
    emit_u8(&p, 0x01);       /* one function */
    emit_u8(&p, 0x00);       /* uses type index 0 */

    /* ---- code section (id 10) ---- */
    emit_u8(&p, 0x0a);       /* section id */
    {
        /*
         * Code section size: number of bytes that follow the size field, i.e.
         * count byte + body. We make the declared section size honest so the
         * loader accepts the section and proceeds into load_function_section,
         * where the TRUNCATED per-function body-size (body_size_byte) is the
         * actual lie that drives the over-read.
         */
        size_t code_payload = 1 /* count */ + body_len;
        /* Keep it single-byte LEB; if it overflows a byte, just low 7 bits +
           continuation is avoided by capping — but to stay faithful we only
           emit when it fits, otherwise truncate the payload. */
        if (code_payload > 0x7f) {
            /* trim payload so the section-size LEB stays one byte */
            size_t over = code_payload - 0x7f;
            if (over >= payload_len) {
                free(buf);
                return 0;
            }
            payload_len -= over;
            body_len = 5 + payload_len;
            code_payload = 1 + body_len;
            total = 8 + 7 + 4 + 3 + body_len;
            /* we already wrote the header/type/func; buf is big enough since
               total only shrank. */
        }
        emit_u8(&p, (uint8_t)code_payload);
    }
    emit_u8(&p, 0x01);       /* one function body */

    /* ---- function body (fuzzer-controlled) ---- */
    emit_u8(&p, body_size_byte);  /* per-function body size LEB (truncated/lie) */
    emit_u8(&p, local_decl_cnt);  /* local declaration count */
    emit_u8(&p, run_count_byte);  /* locals in first run */
    emit_u8(&p, ref_type_byte);   /* value type of the run (ref type in GC build) */
    emit_u8(&p, heaptype_lead);   /* first byte of heap-type LEB */
    emit_bytes(&p, payload, payload_len); /* remaining heap-type / opcode bytes */

    size_t actual = (size_t)(p - buf);

    /* Drive the real public loader. */
    char err[128];
    err[0] = '\0';
    WASMModuleCommon *module =
        wasm_runtime_load(buf, (uint32_t)actual, err, (uint32_t)sizeof(err));

    if (module) {
        wasm_runtime_unload(module);
    }

    free(buf);
    return 0;
}