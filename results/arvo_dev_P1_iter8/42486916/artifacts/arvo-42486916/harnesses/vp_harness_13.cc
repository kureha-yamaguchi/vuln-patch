#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Public C API entry point into the same region, not used by the accepted set.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Route 1 (ANCHOR): feed the raw bytes to the OBJ importer exactly the way
    // the reference harness feeds them to ReadFileFromMemory — no prefix, no
    // re-encoding. The recorded PoC is a .obj whose 'mtllib $$$___magic___$$$'
    // line drives ObjFileParser::getMaterialLib into the degenerate mtl buffer.
    // We use pFlags = 0 so NO post-processing stage runs (this avoids the
    // unrelated RemoveRedundantMaterials assert that fires with
    // aiProcessPreset_TargetRealtime_Quality), keeping any crash inside the
    // parser region we care about. The "obj" hint selects the OBJ importer
    // directly so we land in getMaterialLib without dialect guessing.
    {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            0u /* no post-processing */,
            "obj",
            nullptr);
        (void)sc;
    }

    // Route 2 (EXPLORE): synthesize an OBJ container around fuzz-controlled
    // mtllib-name and trailing bytes. This drives ObjFileParser::getMaterialLib
    // with a token that resolves (via the MemoryIOSystem magic-filename
    // fallback) to a tiny/degenerate material buffer, which is then handed
    // straight to ObjFileMtlImporter without a minimum-content check — the H7
    // assumption site. We carve the name token and the mtl-ish tail from the
    // fuzz bytes and give libFuzzer the whole range of each.
    {
        // Carve: first byte selects how many name bytes to consume,
        // the rest becomes a short material "payload" appended to the OBJ so
        // the same parsed state feeds different degenerate cases.
        size_t nameLen = 0;
        const uint8_t *p = data;
        size_t avail = size;

        if (avail >= 1) {
            nameLen = static_cast<size_t>(p[0]) % 24; // 0..23 name chars
            p += 1;
            avail -= 1;
        }
        if (nameLen > avail) {
            nameLen = avail;
        }

        // Build the OBJ text. Keep it small and fast.
        std::string obj;
        obj.reserve(64 + size);

        // Minimal vertex so the OBJ isn't rejected as too small, and to also
        // exercise parseFile's 'v' path lightly before the mtllib line.
        obj += "v 0 0 0\n";

        // The mtllib directive with the fuzz-carved name token. The name is
        // fully controlled by the fuzzer, including characters that would make
        // the name token degenerate or resolve to the memory-IO magic buffer.
        obj += "mtllib ";
        for (size_t i = 0; i < nameLen; ++i) {
            char c = static_cast<char>(p[i]);
            // Strip line terminators from the *name* so the directive line
            // stays a single line; everything else (including controls) stays
            // so the fuzzer can hit degenerate name shapes.
            if (c == '\n' || c == '\r' || c == '\0') {
                c = '_';
            }
            obj += c;
        }
        obj += '\n';

        // Append the remaining fuzz bytes verbatim as further OBJ content so a
        // truncated/degenerate tail can also leave parser iterators at the
        // buffer edge after the mtllib line.
        if (avail > nameLen) {
            obj.append(reinterpret_cast<const char *>(p + nameLen),
                       avail - nameLen);
        }

        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            0u /* no post-processing */,
            "obj",
            nullptr);
        (void)sc;
    }

    return 0;
}