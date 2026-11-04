#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// C route-in that is uncovered by existing targets.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

using namespace Assimp;

// The magic filename MemoryIOSystem resolves to the in-memory buffer.
// When an .obj references "mtllib <magic>", ObjFileParser::getMaterialLib
// re-opens the same buffer and feeds it to ObjFileMtlImporter, driving
// load()/getFloatValue over the SAME bytes. This opens the under-fuzzed
// MTL path through a public entry the reference harness never exercises.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- Path A: anchor. Feed (data,size) verbatim as an .obj via the C
    // route-in. The recorded PoC maps bytes->buffer exactly as the reference
    // harness does (no re-encoding), so it still reaches getMaterialLib ->
    // ObjFileMtlImporter::load when the buffer contains an openable mtllib.
    {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            aiProcessPreset_TargetRealtime_Quality,
            "obj", nullptr);
        (void)sc;
    }

    // --- Path B: explore. Force the self-referential MTL route so that the
    // material parser (ObjFileMtlImporter::load) runs over the fuzzed bytes
    // as MTL content. We prepend a directive that makes ObjFileParser open the
    // magic memory file as the material library, then append the fuzzed bytes
    // so mutations shape the MTL directive stream (k/K/T/d/N/n float paths).
    {
        // "mtllib <magic>\n" + fuzzed payload (as mtl body when re-opened,
        // but since the whole buffer is the memory file, the obj parser sees
        // the directive, re-opens the same buffer, and the mtl importer then
        // walks the entire thing as material directives).
        std::string buf;
        buf.reserve(size + 64);
        buf += "mtllib ";
        buf += kMagic;
        buf += "\n";
        buf.append(reinterpret_cast<const char *>(data), size);

        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            buf.data(), static_cast<unsigned int>(buf.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "obj", nullptr);
        (void)sc;
    }

    // --- Path C: explore sibling directives directly. Build a minimal MTL-like
    // body that ends abruptly right after a directive char, so load()'s
    // unguarded "++m_DataIt; *m_DataIt" walks past end. Vary which directive is
    // last using the first fuzzed byte, so mutations sweep k/K/T/d/N/n/newmtl.
    {
        static const char *dirs[] = {
            "Ns", "Ni", "Ka", "Kd", "Ks", "Ke", "Tf", "d", "N", "n", "K", "T",
            "newmtl", "illum", "map_Kd", "bump", "refl"
        };
        const unsigned ndirs = sizeof(dirs) / sizeof(dirs[0]);
        unsigned sel = data[0] % ndirs;

        std::string body;
        body += "newmtl m\n";
        // Append the selected directive WITHOUT a trailing value/newline, i.e.
        // the buffer ends mid-directive. This is the exact precondition the
        // crash frames assume cannot happen.
        body += dirs[sel];
        // Optionally splice in a few fuzzed bytes (no newline) to perturb.
        size_t take = size > 4 ? 4 : size;
        if (take > 1) {
            body.append(reinterpret_cast<const char *>(data + 1), take - 1);
        }

        std::string obj;
        obj += "mtllib ";
        obj += kMagic;
        obj += "\n";
        // Keep obj content minimal so the whole memory file, when re-opened as
        // the mtl, is just our crafted body preceding bytes. We append body so
        // that on re-open the mtl importer parses it.
        obj += body;

        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            obj.data(), static_cast<unsigned int>(obj.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "obj", nullptr);
        (void)sc;
    }

    // --- Oracle: determinism / idempotence. Two identical imports of the same
    // bytes through the same API must agree on success/failure. A fix that
    // introduces state-dependent or uninitialized-read behaviour in the MTL
    // path (the region under test) would show up as a disagreement here even
    // without a hard crash.
    {
        Importer impA, impB;
        const aiScene *a = impA.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, "obj");
        const aiScene *b = impB.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, "obj");

        bool okA = (a != nullptr);
        bool okB = (b != nullptr);
        if (okA != okB) {
            fprintf(stderr,
                "[oracle:obj-mtl-determinism] identical input produced "
                "different import outcome (%d vs %d)\n",
                (int)okA, (int)okB);
            aiDetachLogStream(&stream);
            std::abort();
        }
        if (okA && okB) {
            // Same structural top-level counts expected for a pure function of
            // the input bytes.
            if (a->mNumMeshes != b->mNumMeshes ||
                a->mNumMaterials != b->mNumMaterials) {
                fprintf(stderr,
                    "[oracle:obj-mtl-determinism] identical input produced "
                    "different scene shape (meshes %u/%u, materials %u/%u)\n",
                    a->mNumMeshes, b->mNumMeshes,
                    a->mNumMaterials, b->mNumMaterials);
                aiDetachLogStream(&stream);
                std::abort();
            }
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}