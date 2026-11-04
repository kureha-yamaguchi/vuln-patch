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

// C interface entry point (a route not used by the anchor harness)
#include <assimp/importerdesc.h>

extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const struct aiPropertyStore *props);

using namespace Assimp;

// Build an OBJ that drives the "usemtl before any material/mtllib" path:
//   geometry vertices, then 'usemtl <name>' with no preceding 'mtllib'/'newmtl',
//   then face/line/point statements that reference the (possibly null/default)
//   current material. The material name and face indices are fuzzer-owned.
static std::string buildObj(const uint8_t *data, size_t size) {
    std::string obj;
    obj.reserve(size + 128);

    // A few fixed vertices so faces have something to reference.
    obj += "v 0.0 0.0 0.0\n";
    obj += "v 1.0 0.0 0.0\n";
    obj += "v 0.0 1.0 0.0\n";
    obj += "vn 0.0 0.0 1.0\n";
    obj += "vt 0.0 0.0\n";

    // Carve a material name from the leading bytes. Keep it line-safe:
    // stop at a newline so the fuzzer cannot break the OBJ structure, but
    // give it the whole byte range for the name content (incl. spaces -> the
    // getMaterialDesc / getNameNoSpace trimming path).
    size_t nameLen = 0;
    if (size > 0) {
        nameLen = data[0];
        if (nameLen > size - 1) nameLen = (size > 0) ? size - 1 : 0;
        if (nameLen > 64) nameLen = 64;
    }

    obj += "usemtl ";
    for (size_t i = 0; i < nameLen; ++i) {
        unsigned char c = data[1 + i];
        if (c == '\n' || c == '\r' || c == '\0') c = '_';
        obj += (char)c;
    }
    obj += "\n";

    // Emit face/line/point statements referencing the current material.
    // The remaining fuzz bytes drive the primitive tokens so index values,
    // slashes and separators exercise getFace/getMaterialIndex downstream
    // while m_pCurrentMaterial reflects the pre-newmtl state.
    size_t off = 1 + nameLen;
    if (off < size) {
        // A deterministic-ish face referencing valid vertices first, so we
        // actually enter the material-consuming geometry code.
        obj += "f 1 2 3\n";

        // Then let the fuzzer shape additional primitive lines.
        const char kinds[3] = {'f', 'l', 'p'};
        size_t k = 0;
        std::string line;
        for (size_t i = off; i < size; ++i) {
            unsigned char c = data[i];
            if (c == '\n') {
                char kind = kinds[k++ % 3];
                obj += kind;
                obj += ' ';
                obj += line;
                obj += '\n';
                line.clear();
            } else if (c == '\r' || c == '\0') {
                continue;
            } else {
                // keep only token-ish chars to stay on the face-parsing path
                if (c == '/' || c == ' ' || c == '\t' ||
                    (c >= '0' && c <= '9') || c == '-') {
                    line += (char)c;
                } else {
                    // map other bytes into the digit space so indices vary wildly
                    line += (char)('0' + (c % 10));
                }
                if (line.size() > 64) {
                    char kind = kinds[k++ % 3];
                    obj += kind;
                    obj += ' ';
                    obj += line;
                    obj += '\n';
                    line.clear();
                }
            }
        }
        if (!line.empty()) {
            char kind = kinds[k % 3];
            obj += kind;
            obj += ' ';
            obj += line;
            obj += '\n';
        }
    } else {
        obj += "f 1 2 3\n";
    }

    // A trailing 'usemtl' with no newmtl ever defined, to re-exercise the
    // material-desc state at end-of-file with a differently carved name.
    obj += "usemtl ";
    if (size > 2) {
        unsigned char c = data[size - 1];
        if (c == '\n' || c == '\r' || c == '\0') c = 'x';
        obj += (char)c;
    } else {
        obj += "tail";
    }
    obj += "\n";
    obj += "f 1 2 3\n";

    return obj;
}

static bool importOnce(const std::string &obj, bool &hadMeshes) {
    hadMeshes = false;
    // Route in through the C API with an explicit "obj" hint. This selects
    // the OBJ importer via a different public entry point than the reference
    // harness (which passes nullptr to ReadFileFromMemory).
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.c_str(), (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj", nullptr);
    bool ok = (sc != nullptr);
    if (sc) {
        hadMeshes = (sc->mNumMeshes > 0);
    }
    aiReleaseImport(sc);
    return ok;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 2) {
        return 0;
    }

    std::string obj = buildObj(data, size);

    // First import: drives usemtl-before-newmtl geometry path.
    bool meshes1 = false;
    bool ok1 = importOnce(obj, meshes1);

    // Metamorphic / determinism oracle: re-importing the identical byte stream
    // through the same API must yield the same success outcome. Any correct
    // importer is deterministic for a fixed input; a divergence here exposes
    // leftover mutable material state (e.g. m_pCurrentMaterial) influencing
    // the parse across runs — exactly the kind of state the root cause is about.
    bool meshes2 = false;
    bool ok2 = importOnce(obj, meshes2);

    if (ok1 != ok2) {
        fprintf(stderr,
                "[oracle:obj-usemtl-determinism] import success differs across "
                "identical runs: %d vs %d\n", (int)ok1, (int)ok2);
        std::abort();
    }
    if (ok1 && ok2 && meshes1 != meshes2) {
        fprintf(stderr,
                "[oracle:obj-usemtl-determinism] mesh presence differs across "
                "identical runs: %d vs %d\n", (int)meshes1, (int)meshes2);
        std::abort();
    }

    return 0;
}