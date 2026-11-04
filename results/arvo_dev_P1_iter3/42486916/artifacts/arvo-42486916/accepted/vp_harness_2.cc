#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// C API route-in not covered by existing harnesses
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

using namespace Assimp;

// Texture / float directives that getTexture() and getFloatValue() key on.
// We bias the fuzz input toward building an .obj whose mtllib content ends
// right after one of these tokens, so the MTL parser walks off the buffer
// end inside getTexture / CopyNextWord.
static const char *kDirectives[] = {
    "map_Kd", "map_Ka", "map_Ks", "map_Bump", "bump", "refl",
    "disp", "decal", "d", "Ns", "Ni", "Ka", "Kd", "Ks", "Ke", "Tf"
};
static const size_t kNumDirectives = sizeof(kDirectives) / sizeof(kDirectives[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- Route 1 (new entry point): drive the raw bytes, unchanged, through
    // the C API aiImportFileFromMemoryWithProperties. This keeps the PoC's
    // bytes-to-API mapping intact (same (data,size), no re-encoding) while
    // entering the region through a public function no accepted harness calls.
    if (size > 0 && size < (size_t)0x7fffffff) {
        const aiScene *sc1 = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            aiProcessPreset_TargetRealtime_Quality,
            nullptr, nullptr);
        (void)sc1;
    }

    // --- Route 2: construct a synthetic .obj whose material-library content is
    // truncated right after a texture/float directive, then feed it through the
    // Importer so the MTL sub-parser (getTexture / getFloatValue) sees a buffer
    // that ends immediately after a recognised token. We carve the directive
    // selection and the trailing-bytes shape from the fuzz input so libFuzzer
    // can explore which token / truncation combination walks past m_DataItEnd.
    if (size >= 2) {
        size_t sel = data[0] % kNumDirectives;
        const char *directive = kDirectives[sel];

        // Number of trailing payload bytes to append after the directive token.
        // Taking this from the fuzzer (0..n) lets it drive the "ends right after
        // token" condition (0 trailing bytes) as well as near-boundary cases.
        size_t trailCount = data[1];
        if (trailCount > size) trailCount = size;

        // Build an .obj body. The .obj directives also exercise parseFile's
        // per-line switch (the H4 sibling region) before MTL loading.
        std::string obj;
        obj += "o fuzzobj\n";
        obj += "v 0 0 0\n";
        obj += "v 1 0 0\n";
        obj += "v 0 1 0\n";
        obj += "vn 0 0 1\n";
        obj += "vt 0 0\n";
        obj += "mtllib fuzzmat\n";
        obj += "usemtl mat0\n";
        obj += "f 1 2 3\n";

        // The MTL buffer is normally loaded from a separate file; under the
        // in-memory IO system that external file does not exist, so to actually
        // reach the MTL parser we rely on embedding equivalent directive lines
        // into the OBJ stream where the shared tokenizer logic (getTexture,
        // getFloatValue, CopyNextWord) reads the same iterator range. We append
        // a material-style directive line that is truncated at buffer end.
        //
        // Place the chosen directive as the FINAL bytes of the buffer with no
        // trailing newline or data, so the parser matches the token then
        // advances/dereferences past m_DataItEnd.
        std::string body = obj;

        // Append fuzzer-controlled filler lines (raw payload) so mutations vary
        // the parser state before the truncated token is hit.
        size_t off = 2;
        if (trailCount > 0 && off < size) {
            size_t take = trailCount;
            if (off + take > size) take = size - off;
            for (size_t i = 0; i < take; ++i) {
                char c = (char)data[off + i];
                // keep line structure usable but let bytes through
                body.push_back(c);
            }
            body.push_back('\n');
        }

        // Final line: a newmtl to create a material, then the truncated token.
        body += "newmtl mat0\n";
        body += directive;   // NO newline, NO trailing value: ends at buffer end

        const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
            body.c_str(),
            static_cast<unsigned int>(body.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "obj", nullptr);
        (void)sc2;
    }

    // --- Route 3: same idea but through the C++ Importer with an explicit "obj"
    // hint and a directive placed so the token is recognised but the following
    // offset bytes (*(m_DataIt+1..3) in the 'd'/'disp' branch, or CopyNextWord
    // in getTexture) reach past the end. This gives the fuzzer a second shaped
    // seed shape to mutate.
    if (size >= 3) {
        size_t sel = data[2] % kNumDirectives;
        const char *directive = kDirectives[sel];

        std::string mtlish;
        mtlish += "newmtl m\n";
        // Partial 'disp' prefix cases: emit just one or two chars so the
        // *(m_DataIt+1)=='i' etc. checks read beyond the buffer.
        // Choose how many leading chars of the directive to keep from fuzzer.
        size_t keep = (data[0] % strlen(directive)) + 1;
        for (size_t i = 0; i < keep; ++i) {
            mtlish.push_back(directive[i]);
        }
        // Deliberately end here with no space/newline/value.

        std::string obj2;
        obj2 += "o x\n";
        obj2 += "v 0 0 0\n";
        obj2 += mtlish;

        Importer importer;
        const aiScene *sc3 = importer.ReadFileFromMemory(
            obj2.data(), obj2.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc3;
    }

    aiDetachLogStream(&stream);
    return 0;
}