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

// The magic filename that MemoryIOSystem resolves back to the input buffer.
// It is referenced in Importer.cpp as AI_MEMORYIO_MAGIC_FILENAME.
static const char *kMagic = "$$$___magic___$$$";

// The texture-branch leading tokens in ObjFileMtlImporter::load() that
// dereference m_pModel->m_pCurrentMaterial via getTexture() before any
// 'newmtl' has created a material:
//   'map_*' (case 'm'), 'bump' (case 'b'), 'refl' (case 'r'), 'disp' (case 'd'+disp)
static const char *kTexTokens[] = {
    "map_Kd",
    "map_Ka",
    "map_Ks",
    "map_bump",
    "map_d",
    "bump",
    "refl",
    "disp",
};
static const size_t kNumTexTokens = sizeof(kTexTokens) / sizeof(kTexTokens[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time library init matching the reference harness teardown style.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    if (size < 2) {
        return 0;
    }

    // Carve a selector for which texture-branch token leads the buffer.
    // This is the "leading-token selector" the fuzzer owns.
    uint8_t selector = data[0];
    const char *lead = kTexTokens[selector % kNumTexTokens];

    // The remainder of the input is the fuzzer-owned texture-name token (and
    // any trailing bytes). We splice it directly, no re-encoding, so the
    // recorded PoC's bytes still flow through verbatim.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the self-referential OBJ container IN the harness:
    //
    //   <texture-token> <fuzzer payload bytes...>\0
    //   mtllib $$$___magic___$$$
    //
    // When Assimp resolves the 'mtllib' name through MemoryIOSystem, it hands
    // the SAME input buffer back to ObjFileMtlImporter, whose load() sees the
    // leading texture line BEFORE any 'newmtl', so m_pCurrentMaterial is still
    // nullptr. This is the H3 texture route; the fuzzer owns both the selector
    // and the texture-name token, and we do NOT clamp them to safe values.
    //
    // Note: ObjFileImporter requires a minimum file size (ObjMinSize), so the
    // container we emit here is comfortably large enough.
    std::string buf;
    buf.reserve(payloadLen + 64);

    buf += lead;
    buf += ' ';
    // Splice the raw fuzzer bytes as the texture-name token / trailing content.
    // We include everything up to (but not necessarily stopping at) a NUL; the
    // library's line parser decides where tokens end.
    buf.append(reinterpret_cast<const char *>(payload), payloadLen);

    // A NUL byte in the middle of the OBJ buffer (as in the PoC: "...\0mtllib")
    // lets the texture line be the very first MTL-relevant line while the
    // mtllib directive still gets parsed on the OBJ side.
    buf.push_back('\0');

    // The directive that points at the memory-IO magic name, making the OBJ
    // buffer re-parse itself as MTL.
    buf += "mtllib ";
    buf += kMagic;
    buf.push_back('\n');

    // Route in through the C convenience API (a distinct entry point:
    // aiImportFileFromMemoryWithProperties -> Importer::ReadFileFromMemory),
    // driving the self-referential container deeper into the MTL importer's
    // texture branch. Hint "obj" selects the OBJ importer directly.
    const aiScene *scene = aiImportFileFromMemory(
        buf.data(),
        static_cast<unsigned int>(buf.size()),
        0u /* no post-processing: keep the path short and fast */,
        "obj");

    // Metamorphic / invariant oracle around the texture-material route:
    //
    // If the importer actually returned a scene (i.e. the library did NOT
    // crash on the nullptr m_pCurrentMaterial and did NOT reject the file),
    // then on any correct implementation a material-less OBJ must still carry
    // at least the default material created by ObjFileParser. A scene with
    // meshes but zero materials indicates the material-context assumption was
    // violated in a way that produced a silently inconsistent scene — a
    // sibling symptom of the same root cause that no sanitizer flags.
    if (scene != nullptr) {
        if (scene->mNumMeshes > 0 && scene->mNumMaterials == 0) {
            fprintf(stderr,
                    "[oracle:obj-missing-material] scene has %u meshes but 0 materials\n",
                    scene->mNumMeshes);
            std::abort();
        }
        // Any mesh that references a material index must point inside the
        // materials array; an out-of-range index is only possible if material
        // state was mismanaged (the same 'no current material' root cause).
        for (unsigned int i = 0; i < scene->mNumMeshes; ++i) {
            const aiMesh *m = scene->mMeshes[i];
            if (m == nullptr) {
                continue;
            }
            if (scene->mNumMaterials > 0 &&
                m->mMaterialIndex >= scene->mNumMaterials) {
                fprintf(stderr,
                        "[oracle:obj-bad-matindex] mesh %u material index %u >= %u\n",
                        i, m->mMaterialIndex, scene->mNumMaterials);
                std::abort();
            }
        }
        aiReleaseImport(scene);
    }

    return 0;
}