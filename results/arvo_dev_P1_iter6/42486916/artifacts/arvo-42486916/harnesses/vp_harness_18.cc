#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Route-in NOT used by the accepted set: the C API
// aiImportFileFromMemoryWithProperties with a non-default property store.
// This drives the same MemoryIOSystem / Obj importer path that reaches
// ObjFileMtlImporter::load, but through a different public entry point
// (aiImportFileFromMemoryWithProperties) instead of
// Importer::ReadFileFromMemory directly.

using namespace Assimp;

// H2 variant: the MTL's first property line is a color-RGBA keyword
// (Ka/Kd/Ks/Ke or Tf) that appears BEFORE any 'newmtl'. ObjFileMtlImporter::load
// then calls getColorRGBA(&m_pModel->m_pCurrentMaterial->ambient/diffuse/...)
// through a NULL m_pCurrentMaterial. The fuzzer owns the keyword letter and the
// color component bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time library init (log stream like the reference harness).
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 2) {
        return 0;
    }

    // Carve the controlling fields explicitly from the fuzz bytes:
    //   byte[0] selects the color keyword variant.
    //   byte[1] selects whether to emit a two-char keyword prefix (K<x> / T<f>).
    //   remaining bytes become the raw color-component payload (fed to fast_atof
    //   through getColorRGBA) -- NOT clamped, the whole range is given to libFuzzer.
    const uint8_t sel = data[0];
    const uint8_t sub = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    // Build the OBJ container in the harness. The 'mtllib' magic filename makes
    // MemoryIOSystem re-open the same input buffer as the MTL, so the MTL data we
    // need IS this same buffer. We therefore place the color-RGBA property line
    // early, before any 'newmtl' appears, so load() dereferences a NULL material.
    //
    // The magic name AI_MEMORYIO_MAGIC_FILENAME == "$$$___magic___$$$" resolves
    // back to the in-memory buffer (same trick as the recorded PoC).
    const char *magic = "$$$___magic___$$$";

    // Choose the color keyword. All of these route into getColorRGBA with the
    // same missing null-material check (H2).
    const char *kw;
    switch (sel % 5) {
        case 0: kw = "Ka"; break; // ambient
        case 1: kw = "Kd"; break; // diffuse
        case 2: kw = "Ks"; break; // specular
        case 3: kw = "Ke"; break; // emissive
        default: kw = "Tf"; break; // transmission (the 'T' branch)
    }

    std::string obj;
    // First meaningful OBJ directive: point the material library at ourselves.
    obj += "mtllib ";
    obj += magic;
    obj += "\n";

    // The color-RGBA property line BEFORE any newmtl. This is the sibling trigger.
    // (When MemoryIOSystem re-serves this same buffer as the MTL, the parser's
    //  first recognised property keyword is this color line.)
    obj += kw;
    obj += " ";

    // Splice the fuzz-controlled color components in raw. Give the fuzzer the full
    // byte range for the numeric fields; do not sanitise. We keep them printable-ish
    // by appending them directly -- getColorRGBA / fast_atof must tolerate anything.
    if (payload_len > 0) {
        // Keep it bounded so each exec stays fast.
        size_t use = payload_len > 128 ? 128 : payload_len;
        for (size_t i = 0; i < use; ++i) {
            char c = (char)payload[i];
            // Avoid embedding a line-ending or NUL that would prematurely end the
            // property line before getColorRGBA runs; map those to spaces so the
            // keyword branch is still taken, but otherwise pass bytes through.
            if (c == '\n' || c == '\r' || c == '\0') c = ' ';
            obj += c;
        }
    } else {
        obj += "1 1 1";
    }
    obj += "\n";

    // Optionally emit a second, truncated keyword prefix to also exercise the
    // buffer-end / unchecked ++m_DataIt reads in the same branch family, driven by
    // the 'sub' selector. This stays within the same NULL-material assumption.
    if (sub & 1) {
        // e.g. a lone "K" or "T" at end-of-buffer region, before any newmtl.
        if (sub & 2) obj += "K";
        else obj += "T";
    }

    // Now do the real work through a NOT-yet-used public entry point:
    // aiImportFileFromMemoryWithProperties with a dedicated property store.
    aiPropertyStore *props = aiCreatePropertyStore();

    // pHint "obj" steers the importer selection toward the OBJ loader and shapes
    // the fallback ".mtl" name, keeping us on the targeted route.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        props);

    if (sc) {
        aiReleaseImport(sc);
    }
    aiReleasePropertyStore(props);

    return 0;
}