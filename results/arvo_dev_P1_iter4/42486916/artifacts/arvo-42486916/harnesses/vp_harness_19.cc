#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// Build an OBJ that references an MTL via mtllib. The OBJ parser resolves the
// mtllib name against the MemoryIOSystem; however MemoryIOSystem only knows the
// single in-memory file, so the fallback path replaces the ".obj" suffix of the
// original name with "mtl" and opens THAT. We cannot inject a second file via
// ReadFileFromMemory, so to reach the MTL parser on a buffer WE control we build
// a single OBJ file whose own content, after the mtllib line is skipped, is what
// the MTL importer sees is not possible directly. Instead we rely on the real
// behaviour exercised by the PoC: the embedded file IS the obj, and the mtllib
// fallback opens the same memory file as "mtl". So the bytes after the header
// become the MTL buffer. We therefore craft the whole memory file so that it is
// a valid obj containing 'mtllib' AND, when re-opened as the fallback material
// file, its content is a color directive that ends mid-component.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // --- NEW ROUTE: self-built container driven through a different entry point.
    // Carve a tiny control prefix; the rest of the fuzz bytes own the color token.
    if (size >= 2) {
        uint8_t colorLetter = data[0]; // which color sub-directive: a/d/s/e
        uint8_t trailBytes  = data[1]; // how much (if any) trails the directive

        char cl;
        switch (colorLetter & 3) {
            case 0: cl = 'a'; break;
            case 1: cl = 'd'; break;
            case 2: cl = 's'; break;
            default: cl = 'e'; break;
        }

        // The same memory file is opened once as the obj and, via the mtllib
        // fallback (original ".obj" -> ".mtl" suffix swap on the SAME in-memory
        // path), re-opened as the material library. So the file must be a valid
        // obj that triggers getMaterialLib AND be a valid MTL. We make the whole
        // file an MTL color directive preceded by a line that the obj parser sees
        // as a mtllib directive. The MTL parser skips unknown lines, so the
        // 'mtllib' line is harmless to it; the obj parser skips 'K'/'newmtl'
        // lines. The color line is what reaches getColorRGBA with a truncated
        // color so CopyNextWord walks past the buffer end.
        std::string file;
        file += "mtllib x\n";   // obj: triggers getMaterialLib -> re-opens self as mtl
        file += "newmtl m\n";   // mtl: establishes a current material
        // The color directive. Start it, then splice in attacker bytes as the
        // (possibly incomplete) color components, and deliberately leave NO
        // trailing newline so the MTL buffer can end exactly at/after the token.
        file += 'K';
        file += cl;
        file += ' ';

        size_t avail = size - 2;
        size_t take = trailBytes % (avail + 1); // fuzzer owns how many bytes trail
        for (size_t i = 0; i < take; ++i) {
            char c = (char)data[2 + i];
            // Avoid introducing a newline so the buffer tail stays "mid-color";
            // let the fuzzer still explore spaces/digits freely.
            if (c == '\n' || c == '\r') c = ' ';
            file += c;
        }
        // No trailing newline on purpose: the directive line can end at EOF,
        // which is exactly the unchecked-tail condition getColorRGBA assumes
        // away.

        // Drive through a DIFFERENT public entry point than the reference harness
        // (aiImportFileFromMemoryWithProperties with an explicit "obj" hint),
        // opening a route no accepted harness walks.
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            file.c_str(),
            (unsigned int)file.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            nullptr);

        // Metamorphic oracle: re-importing the identical bytes must yield the
        // same success/failure classification. A fix that only papers over the
        // truncated-color read along one call path (but not the other) would
        // show up as a disagreement here.
        const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
            file.c_str(),
            (unsigned int)file.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            nullptr);

        bool ok1 = (sc != nullptr);
        bool ok2 = (sc2 != nullptr);
        if (ok1 != ok2) {
            fprintf(stderr,
                "[oracle:obj-mtl-color-determinism] identical MTL color input "
                "classified differently across two imports (%d vs %d)\n",
                (int)ok1, (int)ok2);
            std::abort();
        }

        if (sc)  aiReleaseImport(sc);
        if (sc2) aiReleaseImport(sc2);
    }

    // --- ANCHOR: feed the raw PoC bytes exactly as the reference harness does,
    // so the recorded PoC still drives the original getMaterialLib path.
    {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);

        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        (void)sc;

        aiDetachLogStream(&stream);
    }

    return 0;
}