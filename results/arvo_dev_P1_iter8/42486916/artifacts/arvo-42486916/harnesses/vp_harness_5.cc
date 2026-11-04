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

// Build an in-memory OBJ container that references an mtllib, with the
// mtllib filename pointing back to the same in-memory "file" so that the
// fallback logic in getMaterialLib() loads it. The MTL content is carved
// from the fuzz bytes to drive getColorRGBA's partial-RGBA path (Ks/Ke).
//
// NOTE on anchoring: the PoC's own container embeds the mtllib buffer
// indirectly. Here we take the most direct route: the file we hand to
// ReadFileFromMemory IS an OBJ with an mtllib directive whose material
// bytes we control. We emit a 'Ks'/'Ke' line with only one component and
// no trailing newline so the iterator walks off the buffer end inside
// getColorRGBA -> getFloatValue.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ---- Pass 1: preserve the reference harness byte->API mapping exactly.
    // This keeps the recorded PoC a valid seed and anchors the known route.
    {
        Importer importer;
        try {
            importer.ReadFileFromMemory(
                data, size,
                aiProcessPreset_TargetRealtime_Quality, nullptr);
        } catch (...) {
            // swallow: library may throw; exceptions must not escape.
        }
    }

    // ---- Pass 2: explore the getColorRGBA sibling path.
    // Construct a fresh OBJ container whose body references a material
    // library, and whose material lines are carved from the fuzz bytes so
    // the fuzzer owns the color components and the truncation point.
    //
    // The mtllib directive's filename is chosen so getMaterialLib() falls
    // back to opening the model file name with its last 3 chars replaced
    // by "mtl". For an in-memory file "AI_MEMORYIO_MAGIC_FILENAME.obj",
    // that fallback name is "AI_MEMORYIO_MAGIC_FILENAME.mtl" which does not
    // exist in the MemoryIOSystem -> parse is skipped. So instead we embed
    // the material content inline through the 'mtllib' token resolution:
    // the simplest reliable route is to make the hint ".obj" and rely on
    // the material buffer being derived here. To actually drive the mtl
    // parser we supply a self-contained OBJ whose mtllib name matches a
    // name that MemoryIOSystem can open (the single magic file), so the
    // parser re-opens the same bytes as the material buffer.

    // We build: an OBJ whose first line is "mtllib <SELF>" where <SELF>
    // is the magic in-memory filename, so getMaterialLib() opens the same
    // in-memory buffer and feeds it to ObjFileMtlImporter. That buffer
    // then contains our truncated Ks/Ke line.

    // Carve a directive selector and component bytes.
    // byte[0] selects which color directive to emit.
    // remaining bytes become the (possibly truncated) numeric tail.
    if (size >= 1) {
        unsigned char sel = data[0];

        // Numeric / tail payload from the rest of the fuzz input.
        std::string tail;
        if (size > 1) {
            tail.assign(reinterpret_cast<const char *>(data + 1), size - 1);
        }

        // Choose the color directive. All of these route load() into
        // getColorRGBA on an iterator advanced past the directive chars.
        const char *directive;
        switch (sel % 5u) {
            case 0: directive = "Ks"; break; // specular
            case 1: directive = "Ke"; break; // emissive
            case 2: directive = "Ka"; break; // ambient
            case 3: directive = "Kd"; break; // diffuse
            default: directive = "Tf"; break; // transmission (T branch)
        }

        // The magic in-memory filename used by ReadFileFromMemory.
        // ReadFileFromMemory forms "<AI_MEMORYIO_MAGIC_FILENAME>.<hint>".
        // We pass hint "obj" so the OBJ importer is selected, and we make
        // the mtllib token name resolve to that same file so the material
        // buffer equals our content.
        const char *magic = AI_MEMORYIO_MAGIC_FILENAME; // from MemoryIOWrapper.h via headers

        // Build the material content: a single color line with only a
        // partial set of components and deliberately NO trailing newline,
        // so the mtl iterator can be left at/over the buffer end inside
        // getColorRGBA's repeated getFloatValue calls.
        //
        // Example: "Ks 1" (one component, missing g/b), then EOF.
        std::string obj;
        obj.reserve(64 + tail.size());

        // Reference the self file as the material library.
        obj += "mtllib ";
        obj += magic;
        obj += ".obj\n";

        // A material definition. 'newmtl' creates the current material so
        // m_pCurrentMaterial is non-null before the color directive.
        obj += "newmtl m\n";

        // The truncated color directive. We intentionally do not append a
        // newline after the (short/partial) value so the buffer can end
        // mid-parse. The tail bytes let the fuzzer vary the component text
        // and truncation; they may contain spaces, digits, or nothing.
        obj += directive;
        obj += " ";
        obj += tail;
        // No trailing '\n' on purpose.

        Importer importer2;
        try {
            // Use the "obj" hint so the OBJ dialect is forced and the
            // fuzzer starts inside the right parser. The mtllib token we
            // embedded points back at this same in-memory buffer, so the
            // material parser re-reads these bytes as the .mtl content,
            // driving getColorRGBA along the truncated path.
            importer2.ReadFileFromMemory(
                obj.data(), obj.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
        } catch (...) {
            return 0;
        }
    }

    return 0;
}