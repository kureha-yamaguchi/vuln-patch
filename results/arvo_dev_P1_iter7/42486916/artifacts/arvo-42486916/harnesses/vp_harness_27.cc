#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// The memory-IO magic filename suffix the library resolves self-references to.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a little room to carve the numeric token from the fuzz bytes.
    if (size < 1) {
        return 0;
    }

    // Build an OBJ buffer in the harness. The crucial scaffold:
    //   - a line starting 'Ns' (or 'Ni') carrying a fuzzer-owned numeric token,
    //     appearing BEFORE any 'newmtl'/'usemtl' so m_pCurrentMaterial is null;
    //   - a 'mtllib' directive naming the memory-IO magic so the SAME buffer is
    //     re-parsed as an MTL file (self reference), driving load() into the
    //     'N' branch => getFloatValue(m_pCurrentMaterial->shineness/ior).
    //
    // The first fuzz byte selects the float sink (even => Ns/shineness,
    // odd => Ni/ior), giving libFuzzer control of which unchecked float path
    // is exercised. The remaining bytes become the numeric token, left fully
    // to the fuzzer (not clamped).
    std::vector<char> obj;
    obj.reserve(size + 64);

    const uint8_t sel = data[0];
    const char *keyword = (sel & 1) ? "Ni " : "Ns ";
    obj.insert(obj.end(), keyword, keyword + 3);

    // Splice the rest of the fuzz bytes in as the numeric token payload.
    // These are the controlling field(s): we hand the whole range to the
    // fuzzer so getFloatValue/fast_atof see arbitrary content.
    for (size_t i = 1; i < size; ++i) {
        unsigned char c = data[i];
        // Keep the token on one logical line: translate hard line breaks to
        // spaces so the Ns/Ni line survives up to the mtllib directive, but
        // otherwise pass the bytes through unaltered.
        if (c == '\n' || c == '\r') {
            c = ' ';
        }
        obj.push_back((char)c);
    }
    obj.push_back('\n');

    // The self-reference enabler: mtllib pointing at the memory magic name.
    // This is the fixed scaffold that makes the OBJ buffer be re-parsed as MTL.
    static const char *mtllib_prefix = "mtllib ";
    obj.insert(obj.end(), mtllib_prefix, mtllib_prefix + strlen(mtllib_prefix));
    obj.insert(obj.end(), kMagic, kMagic + strlen(kMagic));
    obj.push_back('\n');

    // Route: use the C property-store API path (aiCreatePropertyStore +
    // aiImportFileFromMemoryWithProperties + aiReleasePropertyStore). This
    // drives the input through project functions not exercised by the
    // accepted harnesses, while still reaching ObjFileMtlImporter::load's
    // Ns/Ni float branch (getFloatValue through a null m_pCurrentMaterial).
    aiPropertyStore *props = aiCreatePropertyStore();

    const aiScene *scene = aiImportFileFromMemoryWithProperties(
        obj.data(),
        (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        props);

    if (scene != nullptr) {
        aiReleaseImport(scene);
    }
    if (props != nullptr) {
        aiReleasePropertyStore(props);
    }

    return 0;
}