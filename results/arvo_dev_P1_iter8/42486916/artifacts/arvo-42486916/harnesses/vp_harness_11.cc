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
#include <assimp/Exceptional.h>

using namespace Assimp;

// Route H7: Assimp::ObjFileParser::getMaterialLib.
//
// We drive the OBJ parser so that the 'mtllib' directive references a name that
// the MemoryIOSystem cannot open; getMaterialLib then falls back to
// "<modelName>.mtl". Because ReadFileFromMemory's model name is the magic
// in-memory filename, the fallback resolves (via the MemoryIOSystem's magic
// filename matching) back to the SAME in-memory buffer, which is then handed to
// ObjFileMtlImporter as an mtl buffer with ALLOW_EMPTY.
//
// That means the OBJ body bytes ARE the mtl buffer. The fuzzer owns:
//   - the mtllib name token (must NOT resolve, so the fallback branch runs)
//   - the trailing OBJ bytes, which double as degenerate/truncated material
//     directives parsed by the mtl importer (getMaterialLib site assumption:
//     passing a degenerate buffer straight through without bounding content).
//
// We take the distinct public entry point aiImportFileFromMemoryWithProperties
// (not exercised as the main call by the anchor harness) to open a new route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    // First byte selects a degenerate material directive tail to splice in,
    // so the fuzzer can steer which truncated material line the mtl parser
    // walks off the end of. Give it the whole range (no clamp to safe values).
    const uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    // Build an OBJ container in the harness that forces the getMaterialLib
    // fallback branch. The mtllib name is a token the MemoryIOSystem can't open
    // directly, so getMaterialLib takes the "<model>.mtl" fallback which maps
    // back to this very buffer.
    std::string obj;
    obj.reserve(size + 64);

    // A minimal vertex so the OBJ reaches parse of later directives, and so the
    // file is larger than ObjMinSize.
    obj += "o x\n";
    obj += "v 0 0 0\n";

    // The mtllib directive. Use a name token that won't match any real open;
    // the fallback path then feeds this buffer to the mtl importer.
    obj += "mtllib nonexistent_material_file\n";

    // Now splice a degenerate material directive tail that the mtl parser will
    // read past the end of, selected by `sel`. These are crafted to terminate
    // the buffer immediately after the directive char(s), exercising the
    // unguarded ++m_DataIt / CopyNextWord assumptions reached via getMaterialLib.
    switch (sel & 0x07) {
        case 0: obj += "newmtl m\nd";          break; // 'd' alpha, no value
        case 1: obj += "newmtl m\nNs";         break; // specular exponent, truncated
        case 2: obj += "newmtl m\nNi";         break; // ior, truncated
        case 3: obj += "newmtl m\nKa";         break; // ambient color, truncated
        case 4: obj += "newmtl m\nTf";         break; // transmission, truncated
        case 5: obj += "newmtl m\nmap_Kd";     break; // texture, truncated
        case 6: obj += "newmtl m\nillum";      break; // illumination model, truncated
        default: obj += "newmtl m\ndi";        break; // 'd' + partial 'disp' probe
    }

    // Append the fuzzer-owned payload AFTER the degenerate directive so the
    // mutator can both lengthen it (providing a tail) or keep it empty
    // (forcing the buffer to end exactly on the directive). This is where the
    // fuzzer explores the end-of-buffer boundary the getMaterialLib site fails
    // to bound.
    if (payloadLen > 0) {
        obj.append(reinterpret_cast<const char *>(payload), payloadLen);
    }

    try {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            nullptr);
        (void)sc;
    } catch (...) {
        return 0;
    }

    return 0;
}