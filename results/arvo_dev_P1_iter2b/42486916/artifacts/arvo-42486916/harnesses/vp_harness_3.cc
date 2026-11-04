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

// Route: drive the SAME bytes through the FILE-based public entry point
// aiImportFile (-> Importer::ReadFile(const char*, ...) -> BaseImporter::ReadFile
// -> ObjFileImporter::InternReadFile) using a REAL IOSystem on disk rather
// than the MemoryIOSystem used by ReadFileFromMemory. This exercises
// ObjFileParser::getMaterialLib()'s relative-path resolution and the
// fallback ".mtl" open path (m_originalObjFileName.substr(...)) that the
// in-memory route cannot reach, then lands in the same
// ObjFileMtlImporter::load() / getFloatValue() region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > (1u << 20)) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Build a unique temp directory base so the fallback ".mtl" resolution
    // (which replaces the obj extension with "mtl") can actually find a file.
    char dirTmpl[] = "/tmp/objfuzzXXXXXX";
    const char *dir = mkdtemp(dirTmpl);
    if (dir == nullptr) {
        aiDetachLogStream(&stream);
        return 0;
    }

    std::string objPath = std::string(dir) + "/model.obj";
    std::string mtlPath = std::string(dir) + "/model.mtl";

    // The .obj gets the fuzzed bytes verbatim (same bytes->payload mapping as
    // the PoC: the raw buffer is the file content, no re-encoding). If the
    // PoC's "mtllib" directive resolves to a sibling .mtl, or to the fallback
    // "<objname-without-ext>mtl", that material file is parsed next.
    FILE *fobj = fopen(objPath.c_str(), "wb");
    if (fobj) {
        fwrite(data, 1, size, fobj);
        fclose(fobj);
    }

    // Also seed a sibling .mtl file carved from the tail of the input so the
    // material loader has real content to run getFloatValue/getColorRGBA on.
    // Half the time, make the .mtl be a mutated copy of the obj bytes so the
    // same adversarial content reaches the mtl parser directly.
    FILE *fmtl = fopen(mtlPath.c_str(), "wb");
    if (fmtl) {
        // Use the second half of the buffer (if present) as mtl content,
        // otherwise reuse the whole buffer. This gives the fuzzer an
        // independent channel into ObjFileMtlImporter::load().
        size_t off = size / 2;
        const uint8_t *mtlData = data + off;
        size_t mtlLen = size - off;
        if (mtlLen == 0) {
            mtlData = data;
            mtlLen = size;
        }
        fwrite(mtlData, 1, mtlLen, fmtl);
        fclose(fmtl);
    }

    // Public C-API file entry point: distinct route from ReadFileFromMemory.
    const aiScene *sc = aiImportFile(objPath.c_str(),
                                     aiProcessPreset_TargetRealtime_Quality);
    if (sc) {
        aiReleaseImport(sc);
    }

    // Second pass through the C++ Importer::ReadFile(std::string, flags) path
    // (the inline overload named in the crash stack) with no post-processing,
    // so the same parse re-enters the region via a slightly different call
    // configuration.
    {
        Importer importer;
        const aiScene *sc2 = importer.ReadFile(objPath, 0);
        (void)sc2; // owned by importer
    }

    // Clean up temp files/directory.
    remove(objPath.c_str());
    remove(mtlPath.c_str());
    remove(dir);

    aiDetachLogStream(&stream);
    return 0;
}