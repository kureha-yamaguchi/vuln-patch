#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

/*
 * H1: InitElements root-cause probe.
 *
 * InitElements loops io_module->numElementSegments times reading LEBs over
 * elementSection..elementSectionEnd and never re-checks that the section
 * pointer pair spans enough bytes for the declared segment count. If the
 * element-section vector count claims more segments than the payload can
 * supply, ReadLEB_u32 -> ReadLebUnsigned advances `bytes` past `end`.
 *
 * We assemble a minimal, structurally-valid wasm container in-harness and
 * splice fuzz bytes into the element-section count + payload fields, giving
 * libFuzzer the whole range of those controlling values. We then drive the
 * loaded module through m3_RunStart (a public entry the anchored harness
 * does not use) to open a new route into the same region.
 */

static void append(uint8_t *buf, size_t *len, const uint8_t *src, size_t n) {
    memcpy(buf + *len, src, n);
    *len += n;
}
static void append_byte(uint8_t *buf, size_t *len, uint8_t b) {
    buf[(*len)++] = b;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    if (size > 64 * 1024) return 0;

    /* Carve controlling fields from the fuzz input. */
    uint8_t seg_count_leb = data[0];     /* element-segment vector count (1-byte LEB) */
    uint8_t elem_payload_len = data[1];  /* how many payload bytes we actually provide */
    const uint8_t *payload = data + 2;
    size_t payload_avail = size - 2;
    size_t use_payload = elem_payload_len;
    if (use_payload > payload_avail) use_payload = payload_avail;
    if (use_payload > 200) use_payload = 200;

    /* Build the module. */
    static uint8_t mod[4096];
    size_t len = 0;

    /* magic + version */
    static const uint8_t magic[] = { 0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00 };
    append(mod, &len, magic, sizeof(magic));

    /* Type section (id 1): one type () -> () */
    {
        uint8_t body[] = {
            0x01,       /* count */
            0x60,       /* func */
            0x00,       /* num params */
            0x00        /* num results */
        };
        append_byte(mod, &len, 0x01);
        append_byte(mod, &len, (uint8_t)sizeof(body));
        append(mod, &len, body, sizeof(body));
    }

    /* Function section (id 3): one function, type 0 */
    {
        uint8_t body[] = { 0x01, 0x00 };
        append_byte(mod, &len, 0x03);
        append_byte(mod, &len, (uint8_t)sizeof(body));
        append(mod, &len, body, sizeof(body));
    }

    /* Table section (id 4): one funcref table, min 1 */
    {
        uint8_t body[] = {
            0x01,       /* count */
            0x70,       /* funcref */
            0x00,       /* limits: flags=no max */
            0x01        /* min */
        };
        append_byte(mod, &len, 0x04);
        append_byte(mod, &len, (uint8_t)sizeof(body));
        append(mod, &len, body, sizeof(body));
    }

    /* Element section (id 9): fuzzer-controlled count + truncatable payload.
     * We declare seg_count_leb segments but only supply use_payload bytes of
     * segment data, which may be far too few for the declared count. */
    {
        /* Build element section body: [count-LEB][payload...] */
        static uint8_t esec[256];
        size_t elen = 0;
        esec[elen++] = seg_count_leb & 0x7f; /* single-byte LEB count */
        if (use_payload) {
            memcpy(esec + elen, payload, use_payload);
            elen += use_payload;
        }
        append_byte(mod, &len, 0x09);
        append_byte(mod, &len, (uint8_t)elen);
        append(mod, &len, esec, elen);
    }

    /* Code section (id 10): one body = just "end" (0x0b), 0 locals */
    {
        uint8_t body[] = {
            0x01,       /* count */
            0x02,       /* body size */
            0x00,       /* local decl count */
            0x0b        /* end */
        };
        append_byte(mod, &len, 0x0a);
        append_byte(mod, &len, (uint8_t)sizeof(body));
        append(mod, &len, body, sizeof(body));
    }

    /* --- First parse/load to drive InitElements (the anchored region). --- */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;
    IM3Runtime runtime = m3_NewRuntime(env, 128 * 1024, NULL);
    if (!runtime) { m3_FreeEnvironment(env); return 0; }

    IM3Module module = NULL;
    M3Result pr = m3_ParseModule(env, &module, mod, len);
    int loaded_ok = 0;
    if (module) {
        M3Result lr = m3_LoadModule(runtime, module);  /* -> InitElements */
        if (lr == m3Err_none) {
            loaded_ok = 1;
            /* NEW ROUTE: drive the loaded state through m3_RunStart, a public
             * entry the anchored harness never calls. Harmless if no start
             * function; exercises a distinct path over the parsed module. */
            m3_RunStart(module);
        } else {
            m3_FreeModule(module);
        }
    }

    /* --- Metamorphic oracle: parsing identical bytes must accept/reject
     * consistently. A nondeterministic parse accept/reject over the same
     * input violates a property true of any correct parser. --- */
    {
        IM3Environment env2 = m3_NewEnvironment();
        if (env2) {
            IM3Module module2 = NULL;
            M3Result pr2 = m3_ParseModule(env2, &module2, mod, len);
            int parsed1 = (pr == m3Err_none);
            int parsed2 = (pr2 == m3Err_none);
            if (parsed1 != parsed2) {
                fprintf(stderr,
                    "[oracle:parse-determinism] same bytes parsed differently "
                    "(%d vs %d)\n", parsed1, parsed2);
                abort();
            }
            if (module2) m3_FreeModule(module2);
            m3_FreeEnvironment(env2);
        }
    }

    (void)loaded_ok;
    m3_FreeRuntime(runtime);
    m3_FreeEnvironment(env);
    return 0;
}