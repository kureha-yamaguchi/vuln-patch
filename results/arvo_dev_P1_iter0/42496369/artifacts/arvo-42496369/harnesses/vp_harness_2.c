#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "wasm3.h"

#define MAXT (256*1024)

static const char *g_names[] = {
    "fib", "main", "_start", "start", "f", "a", "test", "run", "0", "na"
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > MAXT) {
        return 0;
    }

    /* ---- First parse: anchor path, identical bytes-to-API mapping ---- */
    IM3Environment env = m3_NewEnvironment();
    if (!env) return 0;

    IM3Runtime runtime = m3_NewRuntime(env, 65536, NULL);
    if (!runtime) {
        m3_FreeEnvironment(env);
        return 0;
    }

    IM3Module module = NULL;
    M3Result r1 = m3_ParseModule(env, &module, data, size);

    int parse_ok_1 = (r1 == m3Err_none && module != NULL);

    if (module) {
        /* m3_LoadModule reaches InitElements -> ReadLEB_u32 -> ReadLebUnsigned
           on the element section: this is the InitElements frame from the
           crash report. */
        M3Result rl = m3_LoadModule(runtime, module);

        if (rl == m3Err_none) {
            /* Drive CompileFunction (-> CompileBlockStatements ->
               Compile_ExtendedOpcode -> InitElements-style LEB reads, and
               CompileLocals / Compile_SetLocal / Compile_GetLocal LEB reads)
               by looking up many names so every reachable body is compiled. */
            for (size_t i = 0; i < sizeof(g_names)/sizeof(g_names[0]); ++i) {
                IM3Function f = NULL;
                (void)m3_FindFunction(&f, runtime, g_names[i]);
                /* f may be compiled as a side effect even if lookup later
                   fails; keep going to exercise more LEB-read call paths. */
            }

            /* m3_RunStart also funnels into CompileFunction for the start
               function; exercise it as a distinct entry path. */
            (void)m3_RunStart(module);
        } else {
            /* module not transferred to runtime on load failure */
            m3_FreeModule(module);
            module = NULL;
        }
    }

    m3_FreeRuntime(runtime);   /* frees owned modules */
    m3_FreeEnvironment(env);

    /* ---- Metamorphic / idempotence oracle on the parser ----
       m3_ParseModule is deterministic: parsing the same immutable byte
       buffer twice must yield the same accept/reject decision. The LEB
       readers (ReadLebUnsigned / ReadLEB_u32) consume bytes purely from the
       supplied range, so a differing result between two identical parses of
       an unchanged buffer would indicate the readers walked outside the
       buffer (reading uninitialised / out-of-range memory) — exactly the
       root cause of the reported SEGV. */
    {
        IM3Environment env2 = m3_NewEnvironment();
        if (env2) {
            IM3Module mod2 = NULL;
            M3Result r2 = m3_ParseModule(env2, &mod2, data, size);
            int parse_ok_2 = (r2 == m3Err_none && mod2 != NULL);

            if (parse_ok_1 != parse_ok_2) {
                fprintf(stderr,
                    "[oracle:parse-nondeterminism] m3_ParseModule gave "
                    "different results for identical unchanged input "
                    "(%d vs %d) — LEB reader likely consumed out-of-range "
                    "bytes\n", parse_ok_1, parse_ok_2);
                if (mod2) m3_FreeModule(mod2);
                m3_FreeEnvironment(env2);
                abort();
            }

            if (mod2) m3_FreeModule(mod2);
            m3_FreeEnvironment(env2);
        }
    }

    return 0;
}