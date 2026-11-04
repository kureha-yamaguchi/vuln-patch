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

// Route-in NOT used by accepted harnesses: the C API
// aiImportFileFromMemoryWithProperties, driven through a property store.
#include <assimp/cfileio.h>

using namespace Assimp;

// The magic filename MemoryIOSystem uses to re-open the input buffer.
// The OBJ "mtllib" directive referencing this name makes the loader
// hand the OBJ buffer back as the MTL data.
static const char *kMagic = "$$$___magic___$$$";

// Build an OBJ whose first material-relevant MTL line is an 'illum'
// keyword before any 'newmtl'. Because the OBJ self-references via
// mtllib <magic>, the same buffer is parsed as the MTL, so the
// 'illum' line below is seen by ObjFileMtlImporter::load() with
// m_pCurrentMaterial == nullptr -> getIlluminationModel writes
// through a NULL-based reference (H6).
//
// The fuzzer owns the integer and whitespace bytes after "illum ".
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve a small, fuzz-controlled "illum" argument region from the
    // front of the input; let the whole byte range flow in unclamped.
    // Use up to 16 bytes as the illum-argument payload.
    size_t argLen = size;
    if (argLen > 16) argLen = 16;

    std::string obj;
    obj.reserve(64 + size);

    // Point the material library at the self-referencing magic name so
    // MemoryIOSystem re-opens this very buffer as the MTL.
    obj += "mtllib ";
    obj += kMagic;
    obj += "\n";

    // First material-property keyword with NO preceding 'newmtl'.
    // 'i' branch -> getIlluminationModel(m_pCurrentMaterial->illumination_model).
    obj += "illum ";

    // Splice fuzz bytes into the illum value field. Replace raw NULs and
    // newlines in the carved region so the whole thing stays on one
    // meaningful line (but still drive arbitrary numeric/garbage text).
    for (size_t i = 0; i < argLen; ++i) {
        char c = (char)data[i];
        if (c == '\0') c = '0';
        obj += c;
    }
    obj += "\n";

    // Append the remaining raw fuzz bytes so mutations can grow the
    // parsed MTL state (additional keyword lines, buffer-end edge cases).
    if (size > argLen) {
        obj.append(reinterpret_cast<const char *>(data + argLen), size - argLen);
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // NEW ROUTE: go through the C entry point
    // aiImportFileFromMemoryWithProperties with a real property store,
    // rather than Importer::ReadFileFromMemory used by prior harnesses.
    aiPropertyStore *props = aiCreatePropertyStore();

    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(),
        (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",   // pHint selects the OBJ importer; MTL opened via magic name
        props);

    if (sc) {
        aiReleaseImport(sc);
    }
    aiReleasePropertyStore(props);

    aiDetachLogStream(&stream);
    return 0;
}