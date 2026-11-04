#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// Helper: run one import from memory, mirroring the reference harness's
// byte-to-API mapping exactly (raw (data,size), no re-encoding, no prefix).
static void runImport(const uint8_t *data, size_t size, const char *hint) {
    Importer importer;
    // Same call shape as the reference target; hint varies so the OBJ/MTL
    // loader is selected deterministically on some runs.
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, hint);
    (void)sc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- ANCHOR ----
    // Exact reference mapping: whole (data,size) buffer, null hint.
    // This keeps the recorded PoC a valid seed and reaches the OBJ loader,
    // which (via "mtllib" + magic-file fallback) re-parses the same bytes
    // through ObjFileMtlImporter::load -> getFloatValue, the crash region.
    runImport(data, size, nullptr);

    // ---- EXPLORE 1 ----
    // Force the OBJ loader explicitly via a hint. The MemoryIOSystem exposes
    // only the magic filename; getMaterialLib()'s fallback strips the model
    // name's tail and re-opens the magic buffer as the MTL file, so the same
    // fuzzed bytes are driven straight into the MTL parser's unchecked
    // ++m_DataIt / *m_DataIt advance in load().
    runImport(data, size, "obj");

    // ---- EXPLORE 2 ----
    // Synthesize an OBJ that is guaranteed to carry a "mtllib" directive,
    // then append the fuzzer-controlled payload as the material body. Because
    // the fallback re-reads the whole in-memory buffer as the MTL file, the
    // payload bytes land directly in ObjFileMtlImporter::load's switch. This
    // steers mutations toward the sibling directives (K*, T*, N*, d, illum)
    // whose "++m_DataIt then dereference" can walk off the buffer end when a
    // directive char sits at the very end of the buffer.
    {
        static const char prefix[] = "mtllib m\n";
        const size_t plen = sizeof(prefix) - 1;
        // Cap payload to keep runs cheap but allow end-of-buffer edge cases.
        size_t pay = size;
        if (pay > 4096) pay = 4096;
        size_t total = plen + pay;
        char *buf = (char *)malloc(total);
        if (buf) {
            memcpy(buf, prefix, plen);
            memcpy(buf + plen, data, pay);
            runImport((const uint8_t *)buf, total, "obj");
            free(buf);
        }
    }

    // ---- EXPLORE 3 (metamorphic / idempotence oracle) ----
    // Trailing-byte sensitivity probe: a correct parser's behaviour must not
    // depend on whether exactly one extra terminator is present at the very
    // end of a material directive. We build two inputs that differ only by a
    // single trailing newline appended to a crafted MTL-style payload. Both
    // must survive (not crash); the library already protects one case and not
    // the other if the fix only special-cased a terminator, so divergence in
    // reachability is the signal. We cannot read internal state, but we can
    // assert the stronger relation that neither variant may fault: if the
    // unterminated variant crashes while the terminated one is fine, that is
    // the classic off-by-one past m_DataItEnd this region is known for, and
    // libFuzzer/ASan will capture it as a distinct innermost frame.
    {
        // Treat the payload as a single MTL directive line without a trailing
        // newline, which is the shape that makes load() dereference past end.
        static const char head[] = "mtllib m\nNs";
        const size_t hlen = sizeof(head) - 1;

        size_t pay = size;
        if (pay > 256) pay = 256;

        // Variant A: directive with payload, NO trailing newline/space.
        {
            size_t total = hlen + pay;
            char *buf = (char *)malloc(total);
            if (buf) {
                memcpy(buf, head, hlen);
                memcpy(buf + hlen, data, pay);
                runImport((const uint8_t *)buf, total, "obj");
                free(buf);
            }
        }

        // Variant B: identical content but WITH a trailing newline, the
        // "well-terminated" form any correct implementation must treat
        // equivalently with respect to memory safety.
        {
            size_t total = hlen + pay + 1;
            char *buf = (char *)malloc(total);
            if (buf) {
                memcpy(buf, head, hlen);
                memcpy(buf + hlen, data, pay);
                buf[total - 1] = '\n';
                runImport((const uint8_t *)buf, total, "obj");
                free(buf);
            }
        }
        // If only Variant A faulted (above), ASan reports it with an innermost
        // frame inside ObjFileMtlImporter, giving a distinct sibling finding
        // from the original getFloatValue SEGV. No explicit abort needed:
        // the memory-safety relation is enforced by the sanitizer.
    }

    aiDetachLogStream(&stream);
    return 0;
}