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

using namespace Assimp;

// H4: Assimp::ObjFileParser::getMaterialDesc — exercise the OBJ-side
// 'usemtl before any material is defined' path. We build an OBJ that has
// geometry and a 'usemtl foo' line with NO mtllib / newmtl, then let the
// face code run against whatever material state the parser ends up in.
//
// We keep the reference harness's byte-to-API mapping intact by ALSO feeding
// the raw (data,size) to ReadFileFromMemory with the default hint, so the
// recorded PoC still reaches its original crash site. The crafted OBJ pass
// runs first, opening the new route (getMaterialDesc / getVector3 / getFace),
// before the anchored verbatim call that reproduces the known path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- Route 1: crafted OBJ exercising the usemtl-before-material path ----
    // Carve a material name out of the fuzz bytes (the fuzzer owns it).
    // Use up to 32 bytes of the input as the usemtl name, sanitised so it
    // stays on one token / one line but is otherwise attacker-controlled.
    {
        size_t nameLen = size < 32 ? size : 32;
        std::string matName;
        matName.reserve(nameLen);
        for (size_t i = 0; i < nameLen; ++i) {
            char c = (char)data[i];
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '\0') {
                c = '_';
            }
            matName.push_back(c);
        }
        if (matName.empty()) {
            matName = "x";
        }

        // Derive face indices from the tail bytes so the fuzzer owns them too.
        // These are intentionally NOT clamped to valid ranges.
        unsigned i0 = 1, i1 = 2, i2 = 3;
        if (size >= 3) {
            i0 = (unsigned)data[size - 1];
            i1 = (unsigned)data[size - 2];
            i2 = (unsigned)data[size - 3];
            if (i0 == 0) i0 = 1;
            if (i1 == 0) i1 = 1;
            if (i2 == 0) i2 = 1;
        }

        std::string obj;
        obj.reserve(256);
        obj += "v 0.0 0.0 0.0\n";
        obj += "v 1.0 0.0 0.0\n";
        obj += "v 0.0 1.0 0.0\n";
        // usemtl referencing a material that was never created (no mtllib, no newmtl)
        obj += "usemtl ";
        obj += matName;
        obj += "\n";
        // a face referencing possibly-out-of-range indices, drives
        // m_pCurrentMaterial / getMaterialDesc downstream state
        obj += "f ";
        obj += std::to_string(i0);
        obj += " ";
        obj += std::to_string(i1);
        obj += " ";
        obj += std::to_string(i2);
        obj += "\n";
        // another usemtl + material-color line to keep state churning
        obj += "usemtl ";
        obj += matName;
        obj += "2\n";
        obj += "f ";
        obj += std::to_string(i2);
        obj += " ";
        obj += std::to_string(i1);
        obj += " ";
        obj += std::to_string(i0);
        obj += "\n";

        Importer importer;
        // Force OBJ importer selection via the ".obj" hint, so this input
        // goes straight into parseFile -> getMaterialDesc without needing
        // the magic mtllib self-reference.
        importer.ReadFileFromMemory(obj.data(), obj.size(),
                                    aiProcessPreset_TargetRealtime_Quality,
                                    "obj");
    }

    // ---- Route 2 (anchor): verbatim PoC mapping, same as reference harness ----
    // This keeps the recorded PoC a valid seed that reaches the known crash
    // site (self-referencing mtllib -> ObjFileMtlImporter) on the vulnerable
    // build, while running the new route above first on the fixed build.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality,
                                    nullptr);
    }

    return 0;
}