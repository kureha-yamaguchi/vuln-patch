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

// H5: drive the OBJ-side material path in ObjFileParser::parseFile.
//
// ANCHOR: the recorded PoC is an OBJ buffer whose 'mtllib' points at the
// self-referential MemoryIO magic name, so the same bytes are re-parsed as MTL
// and getFloatValue writes through a NULL current material. We keep the exact
// byte-to-API mapping of the reference harness (pass (data,size) straight to
// ReadFileFromMemory with an OBJ hint, no re-encoding, no length prefix) so the
// seeded PoC still reaches the region immediately.
//
// EXPLORE: before the anchored call, we run the SAME fuzz bytes through a
// DIFFERENT public entry point / option combination -- we construct an OBJ that
// drives the parser's 'usemtl'/face material path (getMaterialDesc,
// getMaterialIndex, needsNewMesh, createMesh) with an undefined material name
// before any newmtl/mtllib, which is the OBJ-side sibling of the "no current
// material" assumption. This path exercises region functions the MTL-driven
// harnesses do not walk (getMaterialDesc / getMaterialIndex / getFace on an
// undefined material). We disable post-processing on this exploratory pass so
// we do not stumble into the unrelated RemoveRedundantMats assertion.

static void init_once() {
    static bool done = false;
    if (!done) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_once();

    if (size == 0) {
        return 0;
    }

    // ---------------------------------------------------------------
    // EXPLORATION PASS: OBJ-side material path (H5).
    // Build a well-formed-enough OBJ that references an undefined material
    // via 'usemtl' before any 'newmtl'/'mtllib', using fuzz bytes as the
    // material-name token and face indices. This drives parseFile's 'u' and
    // 'f' branches -> getMaterialDesc -> getMaterialIndex / needsNewMesh /
    // createMesh, a route no accepted harness in this set walks.
    //
    // We carve a short material-name token from the leading fuzz bytes (kept
    // raw, not clamped to anything "safe") and splice it into the container.
    // ---------------------------------------------------------------
    {
        // Carve a material-name token: up to 16 bytes of the input, stopping at
        // bytes that would terminate the line so the directive stays on one line.
        std::string matToken;
        size_t take = size < 16 ? size : 16;
        for (size_t i = 0; i < take; ++i) {
            char c = (char)data[i];
            if (c == '\n' || c == '\r' || c == '\0') break;
            matToken.push_back(c);
        }
        if (matToken.empty()) {
            matToken = "m";
        }

        // Carve three face index bytes (raw, full range) from later in the input.
        unsigned a = size > 16 ? (unsigned)data[16] : 1u;
        unsigned b = size > 17 ? (unsigned)data[17] : 2u;
        unsigned c = size > 18 ? (unsigned)data[18] : 3u;

        std::string obj;
        // A couple of vertices so faces have something to index.
        obj += "v 0 0 0\n";
        obj += "v 1 0 0\n";
        obj += "v 0 1 0\n";
        obj += "v 1 1 0\n";
        // usemtl of an UNDEFINED material (no newmtl / mtllib precede it):
        obj += "usemtl ";
        obj += matToken;
        obj += "\n";
        // A face referencing (possibly out-of-range) indices carved from fuzz.
        obj += "f ";
        obj += std::to_string(a ? a : 1u);
        obj += " ";
        obj += std::to_string(b ? b : 2u);
        obj += " ";
        obj += std::to_string(c ? c : 3u);
        obj += "\n";
        // A second usemtl switch, again undefined, to exercise material-desc
        // state transitions / needsNewMesh.
        obj += "usemtl other_undef\n";
        obj += "f 1 2 3\n";

        Importer importer;
        // No post-processing flags here, to avoid the unrelated
        // RemoveRedundantMats assertion in ApplyPostProcessing.
        importer.ReadFileFromMemory(obj.data(), obj.size(), 0u, "obj");
        // scene is owned by importer; do not free.
    }

    // ---------------------------------------------------------------
    // ANCHOR PASS: feed the raw PoC bytes exactly as the reference harness does,
    // so the seeded PoC reaches the self-referential mtllib -> MTL path and the
    // getFloatValue NULL-material deref. Same byte-to-API mapping: (data,size)
    // straight through, nullptr hint lets assimp sniff the OBJ container.
    // ---------------------------------------------------------------
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    return 0;
}