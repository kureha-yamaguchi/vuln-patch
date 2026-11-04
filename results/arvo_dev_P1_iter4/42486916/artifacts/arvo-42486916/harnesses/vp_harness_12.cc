#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H2: drive the MTL color/transmission branch (k/K/T/N/n) so that the
// directive char is the last byte of the buffer and load() dereferences
// *m_DataIt past m_DataItEnd *before* any helper is called.
//
// Route novelty: we reach the Obj/MTL region through the C API
// aiImportFileFromMemoryWithProperties (+ aiCreatePropertyStore), which no
// accepted harness in this set calls, instead of the C++ Importer path.
//
// We ALSO keep the reference harness's exact byte-to-API mapping as the
// anchor (raw data,size handed to ReadFileFromMemory with no re-encoding),
// so the recorded PoC still lands on the original site.

static const char *kMtlDirectives[] = {
    "Ka", "Kd", "Ks", "Ke",   // ambient/diffuse/specular/emissive color
    "Tf",                      // transmission
    "Ns", "Ni",               // float branches reached via N/n
    "K",  "T",  "N", "n",     // lone directive chars (tail-truncation siblings)
    "k"
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- EXPLORATION ROUTE (runs first, so on the fixed build the fuzzer
    // explores it even after the anchored crash is gone) --------------------
    //
    // Build a synthetic OBJ buffer in-memory that:
    //   * begins with 'mtllib <magicname>' so the OBJ parser calls
    //     getMaterialLib(), and
    //   * because MemoryIOSystem only exposes the single magic buffer, the
    //     fallback-mtl path resolves back onto our own buffer, feeding it to
    //     ObjFileMtlImporter whose load() then walks the MTL dialect.
    //
    // We carve a directive selector + tail-length from the fuzz bytes so the
    // fuzzer owns the final directive letter and whether bytes follow it.
    if (size >= 2) {
        uint8_t sel = data[0] % (uint8_t)(sizeof(kMtlDirectives) / sizeof(kMtlDirectives[0]));
        uint8_t tail = data[1]; // whether / how many trailing bytes follow the directive

        const char *dir = kMtlDirectives[sel];

        // Construct an OBJ document. The 'mtllib' line triggers getMaterialLib.
        // Then we append raw fuzz payload so the buffer content varies, and
        // finally terminate the buffer EXACTLY at a chosen directive char to
        // violate the "line is followed by more bytes" assumption.
        std::string doc;
        doc += "mtllib ";
        doc += AI_MEMORYIO_MAGIC_FILENAME; // self-referential magic name
        doc += ".obj\n";
        doc += "newmtl m\n";

        // Splice the remaining fuzz bytes (after the 2 carved selector bytes)
        // into the material body so mutation varies the parsed state.
        if (size > 2) {
            doc.append(reinterpret_cast<const char *>(data + 2), size - 2);
            doc += '\n';
        }

        // Now place the directive. If tail is small/zero we end the buffer at
        // or just after the directive char so load()'s ++m_DataIt then
        // *m_DataIt reads past the end.
        doc += dir;
        uint8_t follow = tail & 0x03;
        for (uint8_t i = 0; i < follow; ++i) {
            // append arbitrary fuzz-derived filler but NO newline so the
            // tail remains unterminated
            doc += (char)('0' + ((tail >> (2 * i)) & 0x7));
        }
        // Intentionally NO trailing newline: the buffer ends at the directive
        // (or a couple of bytes after it) with no line end.

        aiPropertyStore *props = aiCreatePropertyStore();
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            doc.c_str(),
            (unsigned int)doc.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj",
            props);
        if (sc) {
            aiReleaseImport(sc);
        }
        aiReleasePropertyStore(props);
    }

    // ---- ANCHOR: reference byte-to-API mapping, unchanged --------------------
    // Hand the raw (data,size) to ReadFileFromMemory exactly as the reference
    // harness does so the recorded PoC still reproduces the original site.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        (void)sc; // owned by importer; do not free
    }

    aiDetachLogStream(&stream);
    return 0;
}