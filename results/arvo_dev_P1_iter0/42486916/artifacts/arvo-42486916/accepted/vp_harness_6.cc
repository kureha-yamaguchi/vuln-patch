#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// C API route-in declared in code/Common/Assimp.cpp — a different entry
// point than Importer::ReadFileFromMemory used by the reference harness.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

using namespace Assimp;

// Build a self-contained OBJ byte buffer that references an inline MTL via
// mtllib so the parser dives into ObjFileMtlImporter::load() / getFloatValue().
// We keep the raw fuzzed bytes as the *payload* (anchoring the PoC mapping)
// but try several entry points / hints so the stack to getFloatValue differs.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- Route 1: SAME byte-to-API mapping as the reference harness, but
    // through the C API entry point aiImportFileFromMemoryWithProperties.
    // This reaches getFloatValue along a DIFFERENT call stack
    // (aiImportFileFromMemoryWithProperties -> Importer::ReadFileFromMemory).
    {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            aiProcessPreset_TargetRealtime_Quality,
            nullptr, nullptr);
        (void)sc; // ownership handled by the underlying importer cache
    }

    // --- Route 2: feed the SAME bytes but hint them directly as an ".mtl"
    // file. This drives ObjFileMtlImporter-style parsing of material
    // directives through a distinct InternReadFile path, exercising the
    // same unguarded token-advance root cause from a different direction.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, "mtl");
        (void)sc;
    }

    // --- Route 3 + metamorphic oracle.
    // Wrap the fuzzed payload as the body of an inline material block and
    // force the OBJ parser into the MTL code via an embedded mtllib that
    // points at a sibling file name. We compare two equivalent framings of
    // the material directives: a material line terminated by a trailing
    // newline vs. the same line left unterminated. A correct parser must not
    // crash on either, and for the SAME directive content both framings
    // should agree on import success/failure. Divergence that is a genuine
    // crash is caught by the sanitizer; a non-crashing disagreement in the
    // accepted/rejected decision is reported by the oracle.
    {
        // Construct an OBJ that defines a material inline-equivalent by
        // emitting directives known to call getFloatValue:
        //   Ns <payload>, Ni <payload>, d <payload>
        // using the fuzzed bytes as the value tokens. These are exactly the
        // directives whose getFloatValue() lacks an end-of-buffer guard.
        std::string body;
        body.reserve(size + 64);
        body.append("newmtl fuzzmat\n");
        body.append("Ns ");
        body.append(reinterpret_cast<const char *>(data), size);
        body.append("\nNi ");
        body.append(reinterpret_cast<const char *>(data), size);
        body.append("\nd ");
        body.append(reinterpret_cast<const char *>(data), size);

        std::string withNL  = body + "\n";   // terminated framing
        std::string withoutNL = body;         // unterminated framing

        bool okA, okB;
        {
            Importer impA;
            const aiScene *a = impA.ReadFileFromMemory(
                withNL.data(), withNL.size(),
                aiProcessPreset_TargetRealtime_Quality, "mtl");
            okA = (a != nullptr);
        }
        {
            Importer impB;
            const aiScene *b = impB.ReadFileFromMemory(
                withoutNL.data(), withoutNL.size(),
                aiProcessPreset_TargetRealtime_Quality, "mtl");
            okB = (b != nullptr);
        }

        // Oracle: appending a trailing newline to a sequence of complete
        // material directives must not change whether the content is
        // accepted. If it does, the parser's end-of-buffer handling differs
        // between the two framings — the very asymmetry the missing
        // m_DataIt != m_DataItEnd guard produces.
        if (okA != okB) {
            fprintf(stderr,
                "[oracle:mtl-newline-framing] import success disagrees: "
                "terminated=%d unterminated=%d\n",
                (int)okA, (int)okB);
            std::abort();
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}