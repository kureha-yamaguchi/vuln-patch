#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Assimp;

// Build an OBJ container that exercises the OBJ-side material path:
// 'usemtl <token>' and face lines referencing an undefined material,
// before any newmtl/mtllib. The fuzzer owns the material token and the
// face index bytes.
static std::string BuildObj(const uint8_t *data, size_t size) {
    // Carve a material-name token from the head of the input.
    size_t tokLen = 0;
    if (size > 0) {
        tokLen = data[0] % 24; // 0..23
    }
    if (tokLen > size - (size ? 1 : 0)) tokLen = (size ? size - 1 : 0);

    std::string matTok;
    for (size_t i = 0; i < tokLen && (1 + i) < size; ++i) {
        uint8_t c = data[1 + i];
        // Keep tokens on one line; let most byte values through.
        if (c == '\n' || c == '\r' || c == 0) c = 'x';
        matTok.push_back((char)c);
    }
    if (matTok.empty()) matTok = "undefined";

    // The remaining payload drives face index tokens and extra lines.
    size_t off = 1 + tokLen;

    std::string obj;
    obj.reserve(size + 128);

    // usemtl before any newmtl / mtllib -> OBJ-side material state assumption
    obj += "usemtl ";
    obj += matTok;
    obj += "\n";

    // A couple of vertices so faces have something to reference.
    obj += "v 0 0 0\n";
    obj += "v 1 0 0\n";
    obj += "v 0 1 0\n";
    obj += "v 1 1 0\n";

    // Emit face/point/line statements with fuzzer-controlled index tokens.
    // getFace parses these against the current (possibly default/undefined)
    // material; the index bytes are handed straight through unclamped.
    const char faceKinds[3] = { 'f', 'l', 'p' };
    size_t fk = 0;
    for (size_t i = off; i < size; ) {
        char kind = faceKinds[fk % 3];
        ++fk;
        obj.push_back(kind);
        obj.push_back(' ');

        // Build a face line from a slice of fuzz bytes as ASCII-ish indices.
        size_t fieldLen = 1 + (size ? (data[i % size] % 12) : 0);
        for (size_t j = 0; j < fieldLen && i < size; ++j, ++i) {
            uint8_t b = data[i];
            // Map to characters valid-ish in a face field: digits, '/', space.
            char c;
            switch (b % 6) {
                case 0: c = '1'; break;
                case 1: c = '2'; break;
                case 2: c = '3'; break;
                case 3: c = '/'; break;
                case 4: c = ' '; break;
                default: c = (char)('0' + (b % 10)); break;
            }
            obj.push_back(c);
        }
        obj.push_back('\n');

        // Occasionally emit another usemtl referencing a new undefined name,
        // forcing repeated material-desc lookups before any real material.
        if ((fk & 3) == 0) {
            obj += "usemtl ";
            obj += matTok;
            obj += "_";
            obj.push_back((char)('a' + (fk % 26)));
            obj += "\n";
            if (i < size) ++i;
        }
    }

    // Ensure the file is large enough to pass ObjMinSize.
    while (obj.size() < 64) obj += "g grp\n";

    return obj;
}

static size_t CountMeshes(const aiScene *sc) {
    if (!sc) return (size_t)-1;
    return (size_t)sc->mNumMeshes;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- NEW ROUTE: OBJ-side material path (H5) via a synthesised container ---
    // Drive the fuzz bytes through parseFile's 'u'/'f'/'l'/'p' branches, which
    // reach getMaterialDesc / getMaterialIndex / getFace -- the OBJ-side
    // "current material" assumption, a different entry path than the MTL
    // importer crash.  We force the library to take the ".obj" dialect by
    // passing the explicit hint, so the fuzzer starts inside the right parser.
    {
        std::string obj = BuildObj(data, size);

        // Idempotence metamorphic check: parsing the identical OBJ buffer
        // twice must yield the same mesh count.  Any correct implementation
        // is deterministic here; a divergence signals state leakage that no
        // sanitizer would flag.
        size_t n1, n2;
        {
            Importer imp;
            const aiScene *sc = imp.ReadFileFromMemory(
                obj.data(), obj.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            n1 = CountMeshes(sc);
        }
        {
            Importer imp;
            const aiScene *sc = imp.ReadFileFromMemory(
                obj.data(), obj.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            n2 = CountMeshes(sc);
        }

        if (n1 != (size_t)-1 && n2 != (size_t)-1 && n1 != n2) {
            fprintf(stderr,
                "[oracle:obj-parse-idempotence] mesh count diverged across "
                "identical reparse: %zu vs %zu\n", n1, n2);
            std::abort();
        }
    }

    // --- ANCHOR: keep the reference harness's exact byte-to-API mapping so the
    // recorded PoC still flows through the MTL self-reference route as a seed.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}