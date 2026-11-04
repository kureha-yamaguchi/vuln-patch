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

// H2 route: drive the MTL parser's case 'd' displacement check, where
// load() dereferences *(m_DataIt+1..+3) to test for "disp" without verifying
// those offsets are before m_DataItEnd. We construct an .obj that uses the
// 'mtllib' directive to pull in a crafted .mtl file ending in a lone 'd' or
// a truncated "di"/"dis" near the buffer end. We use the C API entry point
// aiImportFileFromMemoryWithProperties (NOT the Importer::ReadFileFromMemory
// C++ method the reference harness uses) to open a different public route in.

using namespace Assimp;

// Oracle: verify that, for a correctly bounded parser, the material directive
// bytes we feed never imply reads outside the mtl buffer we hand it. We can't
// inspect internal iterators from here, but we CAN keep the metamorphic
// relation that importing the same bytes twice yields the same success/failure
// outcome -- any divergence indicates nondeterministic OOB-dependent behaviour.
static const aiScene *import_obj(const char *buf, unsigned int len) {
    return aiImportFileFromMemoryWithProperties(
        buf, len,
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // We need at least a little material body to shape.
    if (size == 0 || size > (1u << 18)) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // Carve a control byte that selects how we truncate the 'd' directive,
    // then let the rest of the fuzz bytes form the material body.
    const uint8_t sel = data[0];
    const uint8_t *body = data + 1;
    size_t body_len = size - 1;

    // The MTL buffer we construct. We embed a material line beginning with 'd'
    // (the alpha / disp directive) and deliberately truncate what follows so
    // that the case 'd' branch reads *(m_DataIt+1..+3) past the end.
    std::string mtl;
    mtl.reserve(body_len + 32);

    // Start a material so m_pCurrentMaterial is valid when 'd' is hit.
    mtl += "newmtl m\n";

    // Mix the raw fuzz bytes into the material body so mutations steer the
    // parser, then place the vulnerable 'd'-prefixed token at the very end
    // with no trailing newline / data -- exactly the end-of-buffer condition.
    mtl.append(reinterpret_cast<const char *>(body), body_len);

    // Append a 'd'-directive fragment chosen by sel, with NO trailing bytes.
    switch (sel & 0x03) {
        case 0: mtl += "\nd";    break;  // lone 'd': reads (+1),(+2),(+3) OOB
        case 1: mtl += "\ndi";   break;  // "di": reads (+2),(+3) OOB
        case 2: mtl += "\ndis";  break;  // "dis": reads (+3) OOB
        case 3: mtl += "\ndisp"; break;  // full token -> getTexture() path
    }
    // IMPORTANT: no newline after the final token -- that is what pushes the
    // iterator to the buffer end right where the displacement check runs.

    // Build the .obj that references the above material via 'mtllib'.
    // We encode the mtl content directly? No -- mtllib loads a *file*. The
    // MemoryIOSystem only exposes the single in-memory buffer, so the
    // material file won't resolve and getMaterialLib takes the fallback:
    // it derives "<objname minus 3 chars>mtl" and reopens the same memory
    // magic file. To actually feed the mtl body to ObjFileMtlImporter we must
    // make the loaded buffer BE the mtl content. The simplest robust route is
    // to make the whole in-memory file parse as .obj and let the 'mtllib'
    // fallback re-open the same memory stream, whose bytes then get handed to
    // the MTL importer. So we craft the obj so that when re-read as mtl it
    // contains our vulnerable 'd' token.

    // Compose a single buffer that works as both: it begins with a minimal
    // obj that forces material-lib loading, and the trailing portion is the
    // mtl body ending in the truncated 'd' directive. The fallback reopen of
    // the memory file feeds this whole buffer to the MTL importer.
    std::string obj;
    obj.reserve(mtl.size() + 64);
    obj += "mtllib x\n";      // triggers getMaterialLib()
    obj += mtl;               // the material body, parsed as mtl on fallback

    // First import (anchored route through the C API).
    const aiScene *s1 = import_obj(obj.c_str(), (unsigned int)obj.size());
    if (s1) {
        aiReleaseImport(s1);
    }

    // Metamorphic / idempotence oracle: re-importing identical bytes must
    // produce the same success/failure classification. Divergence here would
    // reveal state leaking across imports tied to the OOB read.
    bool ok1 = (s1 != nullptr);
    const aiScene *s2 = import_obj(obj.c_str(), (unsigned int)obj.size());
    bool ok2 = (s2 != nullptr);
    if (s2) {
        aiReleaseImport(s2);
    }
    if (ok1 != ok2) {
        fprintf(stderr, "[oracle:obj_mtl_import_determinism] "
                        "same input gave different success results (%d vs %d)\n",
                (int)ok1, (int)ok2);
        std::abort();
    }

    aiDetachLogStream(&stream);
    return 0;
}