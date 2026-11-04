#include "wasm_runtime_common.h"
#include "wasm_export.h"
#include "bh_read_file.h"
#include <stdlib.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <iostream>
#include <vector>

#include <cstdint>
#include <cstddef>

using namespace std;

/* Public loader entry points from the project. */
extern "C" WASMModuleCommon *
wasm_runtime_load_ex(uint8 *buf, uint32 size, const LoadArgs *args,
                     char *error_buf, uint32 error_buf_size);

extern "C" WASMModuleCommon *
wasm_runtime_load(uint8 *buf, uint32 size, char *error_buf,
                  uint32 error_buf_size);

/*
 * H1: load_function_section second-pass local declaration re-walk.
 *
 * Route (new): LLVMFuzzerTestOneInput -> wasm_runtime_init
 *   -> wasm_runtime_load_ex(data,size, args{wasm_binary_freeable=true})
 *   -> wasm_load -> wasm_loader_load -> load -> load_from_sections
 *      (is_load_from_file_buf = !wasm_binary_freeable = false)
 *   -> load_function_section -> (second pass walks local decls)
 *   -> wasm_loader_prepare_bytecode -> read_leb -> bh_leb_read
 *
 * No accepted harness calls wasm_runtime_load_ex directly, and none sets
 * wasm_binary_freeable=true, so this drives the identical parse region through
 * a bounds-pointer configuration (is_load_from_file_buf=false) that the fix
 * may not have re-tested.
 *
 * The container header (\0asm v1 + type/function/code section framing) is
 * emitted here so the fuzzer starts inside the MVP wasm dialect. The fields
 * that control the root-cause assumption -- the per-function body size LEB,
 * the local-declaration count, the per-run local count/type, and the trailing
 * opcode immediate -- are carved directly from the fuzz bytes and handed to the
 * library UNCLAMPED, so a declared body size that cannot contain its declared
 * local runs reaches the loader exactly as in the PoC family.
 */

static bool g_inited = false;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_inited) {
        if (!wasm_runtime_init())
            return 0;
        g_inited = true;
    }

    if (size < 4)
        return 0;

    /*
     * ANCHOR path: the recorded PoC is itself a full wasm module beginning with
     * "\0asm\x01\0\0\0". When the fuzzer feeds us that PoC (or a mutation that
     * still carries the magic), pass the bytes straight through -- same
     * bytes-to-API mapping as the reference harness -- but via the new
     * wasm_runtime_load_ex route with wasm_binary_freeable toggled by the first
     * carved byte.
     *
     * EXPLORE path: when the input does not begin with the wasm magic, we build
     * a minimal MVP container in the harness and splice the fuzz bytes into the
     * code-section body (body size / local decls / opcodes), so the fuzzer
     * starts inside the right dialect and controls exactly the fields that
     * drive load_function_section's body-vs-section bound confusion.
     */

    const uint8_t wasm_magic[4] = { 0x00, 0x61, 0x73, 0x6d };
    bool has_magic = (size >= 4 && memcmp(data, wasm_magic, 4) == 0);

    std::vector<uint8_t> module_bytes;

    if (has_magic) {
        /* Direct pass-through of the fuzzed module bytes. */
        module_bytes.assign(data, data + size);
    }
    else {
        /*
         * Build an MVP module whose code-section body is shorter than the
         * local declarations it announces, mirroring the PoC's shape:
         *   type   : (func (param ...) )   -- one type
         *   func   : one function of type 0
         *   code   : one body whose declared size + local runs are carved
         *            from the fuzz bytes, so a run can straddle the body end.
         *
         * We carve the controlling fields from the first bytes and dump the
         * rest as the body payload, unclamped.
         */
        uint8_t body_size   = data[0];          /* declared body LEB (unclamped) */
        uint8_t decl_count  = data[1];          /* local-decl count (unclamped) */
        uint8_t run_count   = data[2];          /* a run's local count */
        uint8_t run_type    = data[3];          /* a run's value type */

        const uint8_t *payload = data + 4;
        size_t payload_len = size - 4;

        /* Header: \0asm v1 */
        const uint8_t hdr[8] = { 0x00, 0x61, 0x73, 0x6d,
                                 0x01, 0x00, 0x00, 0x00 };
        module_bytes.insert(module_bytes.end(), hdr, hdr + 8);

        /* Type section (id=1): one type "(func (param i32))" style.
         * size=5, count=1, FUNC(0x60), param_count=1, param=i32(0x7f),
         * result_count=0 */
        const uint8_t typesec[] = { 0x01, 0x05, 0x01, 0x60, 0x01, 0x7d, 0x00 };
        module_bytes.insert(module_bytes.end(), typesec, typesec + sizeof(typesec));

        /* Function section (id=3): count=1, type index 0 */
        const uint8_t funcsec[] = { 0x03, 0x02, 0x01, 0x00 };
        module_bytes.insert(module_bytes.end(), funcsec, funcsec + sizeof(funcsec));

        /* Memory section (id=5): count=1, flags=0, min=0 -- harmless */
        const uint8_t memsec[] = { 0x05, 0x03, 0x01, 0x00, 0x20 };
        module_bytes.insert(module_bytes.end(), memsec, memsec + sizeof(memsec));

        /*
         * Code section (id=10). We construct the single function body from the
         * carved control fields followed by the fuzz payload. The code-section
         * declared size is set to span to EOF (section runs long, body runs
         * short) -- exactly the body-vs-section-end mismatch H1 relies on.
         */
        std::vector<uint8_t> body;
        body.push_back(body_size);   /* per-function body size LEB (carved) */
        body.push_back(decl_count);  /* local-declaration count (carved) */
        body.push_back(run_count);   /* first run: local count (carved) */
        body.push_back(run_type);    /* first run: value type (carved) */
        /* trailing opcode stream / further runs: raw fuzz payload */
        body.insert(body.end(), payload, payload + payload_len);

        /* code section: id, size, func_count=1, then body */
        std::vector<uint8_t> codesec;
        /* func_count (1) + body contents */
        size_t code_payload = 1 + body.size();
        codesec.push_back(0x0a);                 /* section id = code */
        /* section size as single LEB byte if it fits, else two bytes */
        if (code_payload < 0x80) {
            codesec.push_back((uint8_t)code_payload);
        }
        else {
            codesec.push_back((uint8_t)((code_payload & 0x7f) | 0x80));
            codesec.push_back((uint8_t)((code_payload >> 7) & 0x7f));
        }
        codesec.push_back(0x01);                 /* func count = 1 */
        codesec.insert(codesec.end(), body.begin(), body.end());

        module_bytes.insert(module_bytes.end(), codesec.begin(), codesec.end());
    }

    if (module_bytes.size() > 0xffffffffu)
        return 0;

    /* Select the freeable configuration from a fuzz byte so both the
     * is_load_from_file_buf=true and =false branches of load_from_sections
     * get exercised across inputs. */
    bool freeable = (data[0] & 0x01) != 0;

    /* --- NEW ROUTE: wasm_runtime_load_ex with explicit LoadArgs --- */
    {
        std::vector<uint8_t> buf1(module_bytes.begin(), module_bytes.end());
        LoadArgs args;
        memset(&args, 0, sizeof(args));
        args.name = (char *)"";
        args.wasm_binary_freeable = freeable; /* flips is_load_from_file_buf */
        args.no_resolve = false;

        char err[128];
        err[0] = '\0';
        WASMModuleCommon *m1 = wasm_runtime_load_ex(
            (uint8 *)buf1.data(), (uint32)buf1.size(), &args, err, sizeof(err));

        /*
         * ORACLE: a correct loader must give a deterministic accept/reject for
         * the same bytes regardless of the wasm_binary_freeable flag. That flag
         * only changes the memory-ownership strategy, not the validity of the
         * module. If freeable=true accepts a module that the freeable=false
         * (file-buf) path rejects (or vice versa), the two code paths disagree
         * on bounds -- precisely the kind of body-vs-section-end confusion H1
         * is about.
         */
        {
            std::vector<uint8_t> buf2(module_bytes.begin(), module_bytes.end());
            LoadArgs args2;
            memset(&args2, 0, sizeof(args2));
            args2.name = (char *)"";
            args2.wasm_binary_freeable = !freeable;
            args2.no_resolve = false;

            char err2[128];
            err2[0] = '\0';
            WASMModuleCommon *m2 = wasm_runtime_load_ex(
                (uint8 *)buf2.data(), (uint32)buf2.size(), &args2, err2,
                sizeof(err2));

            bool a1 = (m1 != nullptr);
            bool a2 = (m2 != nullptr);

            if (a1 != a2) {
                fprintf(stderr,
                        "[oracle:freeable_disagree] load accept differs by "
                        "wasm_binary_freeable: freeable=%d->%d other=%d->%d "
                        "err1='%s' err2='%s'\n",
                        (int)freeable, (int)a1, (int)(!freeable), (int)a2, err,
                        err2);
                std::abort();
            }

            if (m2)
                wasm_runtime_unload(m2);
        }

        if (m1)
            wasm_runtime_unload(m1);
    }

    return 0;
}