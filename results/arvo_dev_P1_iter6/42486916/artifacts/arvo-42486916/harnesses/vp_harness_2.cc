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

// The MemoryIOSystem magic filename that ReadFileFromMemory uses to refer to
// the in-memory buffer. ReadFileFromMemory forms "<magic>.<hint>" and opens it;
// an OBJ 'mtllib <magic>' re-opens the same buffer as the MTL file.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    // --- H2: drive ObjFileMtlImporter::load() into the color-RGBA path
    // (getColorRGBA) before any 'newmtl', through a self-referencing mtllib.
    //
    // Carve the controlling fields from the fuzz bytes:
    //   byte 0 -> selects the color keyword letter (a/d/s/e for 'K', or 'f' for 'T')
    //   remaining bytes -> spliced in as the color-component payload, so the
    //   fuzzer owns the values fast_atof()/getColorRGBA() will parse.
    uint8_t sel = data[0] % 5;

    // Build the color property line prefix. These lines appear BEFORE any
    // 'newmtl', so m_pCurrentMaterial is still null when getColorRGBA runs.
    std::string prop;
    switch (sel) {
        case 0: prop = "Ka "; break; // ambient
        case 1: prop = "Kd "; break; // diffuse
        case 2: prop = "Ks "; break; // specular
        case 3: prop = "Ke "; break; // emissive
        default: prop = "Tf "; break; // transmission
    }

    // Splice the fuzzer-controlled payload (the color components) in after the
    // keyword. Keep raw bytes; the parser tokenizes on whitespace / line-ends.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Construct the combined OBJ+MTL buffer. Because the OBJ references itself
    // as the material library via the magic filename, this same buffer is
    // handed back as the MTL and parsed by ObjFileMtlImporter::load().
    std::string buf;
    buf.reserve(payloadLen + 128);

    // OBJ side: reference the in-memory buffer as the material library.
    buf += "mtllib ";
    buf += kMagic;
    buf += "\n";

    // MTL side (same buffer, no 'newmtl' first): color property line.
    buf += prop;
    buf.append(reinterpret_cast<const char *>(payload), payloadLen);
    buf += "\n";

    // Ensure the OBJ importer accepts the file size (ObjMinSize check).
    // Pad with a couple of harmless lines to be safe without disturbing parse.
    buf += "# \n";

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf.data(), buf.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj");
    (void)sc;

    return 0;
}