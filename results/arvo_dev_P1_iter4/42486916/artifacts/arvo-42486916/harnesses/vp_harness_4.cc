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

// The MemoryIOSystem resolves any "mtllib <name>" reference back to the single
// in-memory buffer we hand to the importer (the magic filename). That means the
// OBJ buffer IS the MTL buffer. So an OBJ that begins with 'mtllib <magic>' and
// then contains an MTL color directive (Ka/Kd/Ks/Ke/Tf) that ends mid-color will
// drive ObjFileMtlImporter::getColorRGBA off the end of the buffer (H4), the same
// root cause (bare ++m_DataIt / CopyNextWord past m_DataItEnd) as getFloatValue.

static void run_once(const uint8_t *buf, size_t len, const char *hint,
                     bool via_props) {
    if (via_props) {
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            (const char *)buf, (unsigned int)len,
            aiProcessPreset_TargetRealtime_Quality, hint, nullptr);
        if (sc) {
            aiReleaseImport(sc);
        }
    } else {
        Importer importer;
        importer.ReadFileFromMemory(buf, len,
            aiProcessPreset_TargetRealtime_Quality, hint);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // --- ANCHOR ---
    // Feed the raw bytes to the API exactly as the reference harness does, with
    // a nullptr hint, so the recorded PoC reaches getMaterialLib/load unchanged.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    // --- EXPLORE: H4 getColorRGBA via a self-referencing mtllib ---
    // Build an OBJ container in the harness whose mtllib resolves to the same
    // in-memory buffer, then append a color directive terminated mid-component.
    // The fuzzer owns the directive letter, sub-directive, and the color field
    // bytes (number/format of components), so it can drive getColorRGBA to read
    // past m_DataItEnd.

    // Carve controlling bytes.
    // byte0 -> which color directive family
    // byte1 -> sub-directive selector for K-family (a/d/s/e)
    // byte2 -> whether to append a trailing newline/space (end-of-buffer control)
    // remaining bytes -> the raw color payload (components), spliced verbatim.
    const uint8_t sel_dir = data[0];
    const uint8_t sel_sub = size > 1 ? data[1] : 0;
    const uint8_t tail_mode = size > 2 ? data[2] : 0;
    const uint8_t *payload = size > 3 ? data + 3 : data + size;
    size_t payload_len = size > 3 ? size - 3 : 0;

    std::string mtl;

    // Choose the color directive to steer into getColorRGBA / getFloatValue.
    switch (sel_dir % 6) {
        case 0: { // K-family color: Ka/Kd/Ks/Ke
            char sub;
            switch (sel_sub % 4) {
                case 0: sub = 'a'; break;
                case 1: sub = 'd'; break;
                case 2: sub = 's'; break;
                default: sub = 'e'; break;
            }
            mtl += 'K';
            mtl += sub;
            break;
        }
        case 1: // transmission Tf -> getColorRGBA
            mtl += "Tf";
            break;
        case 2: // alpha 'd ' -> getFloatValue
            mtl += "d";
            break;
        case 3: // specular exponent Ns -> getFloatValue
            mtl += "Ns";
            break;
        case 4: // index of refraction Ni -> getFloatValue
            mtl += "Ni";
            break;
        default: // uppercase K with ambient -> getColorRGBA
            mtl += "Ka";
            break;
    }

    // Separator between directive and its (partial) color payload. We may omit it
    // entirely so the buffer ends right at the directive characters.
    if ((tail_mode & 0x1) == 0) {
        mtl += ' ';
    }

    // Splice the fuzzer-owned color payload verbatim: it can be empty (buffer
    // ends at the directive), one component, two components, etc. Do NOT clamp.
    mtl.append((const char *)payload, payload_len);

    // Optionally DO NOT add a trailing newline so the buffer ends exactly where
    // the color parse is still consuming words -> walks past m_DataItEnd.
    if ((tail_mode & 0x2) != 0) {
        mtl += '\n';
    }

    // Now construct the OBJ that references this MTL text. Because the
    // MemoryIOSystem maps the mtllib name onto the SAME in-memory buffer, we
    // put the material directive text first and have the OBJ-level mtllib line
    // simply point to the magic file (any name resolves to our buffer).
    //
    // Layout: the MTL directive lines first (parsed when the buffer is loaded as
    // the material library), with the OBJ 'mtllib' line triggering getMaterialLib.
    std::string obj;
    obj += "mtllib m\n";  // triggers getMaterialLib -> loads this very buffer
    obj += mtl;           // the (possibly truncated) color directive tail

    // Ensure minimum size (ObjMinSize check) so InternReadFile does not bail.
    while (obj.size() < 16) {
        obj += ' ';
    }

    // Drive it twice through two public entry points to open a new route:
    // once via Importer::ReadFileFromMemory with an explicit "obj" hint, and
    // once via the C API aiImportFileFromMemoryWithProperties (uncovered path).
    run_once((const uint8_t *)obj.data(), obj.size(), "obj", false);
    run_once((const uint8_t *)obj.data(), obj.size(), "obj", true);

    return 0;
}