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

// C API for property-store route (public, declared in cimport.h)
// aiImportFileFromMemoryWithProperties / aiCreatePropertyStore / aiReleasePropertyStore
// are part of the public C interface.

using namespace Assimp;

// Build a single-file in-memory OBJ. The MemoryIOSystem maps the whole buffer
// to one magic filename, so an OBJ that says 'mtllib <same file>' re-opens the
// same bytes as its MTL. We therefore craft a buffer that is valid as *both*:
// an OBJ line 'mtllib ...' triggers getMaterialLib(), which re-parses the same
// bytes through ObjFileMtlImporter. The MTL interpretation sees the leading
// directive letters. We place an 'Ns' or 'Ni' directive at the very end so the
// specular-exponent / IOR float read in getFloatValue walks off the buffer.

static std::string buildContainer(const uint8_t *data, size_t size) {
    // First fuzz byte selects the trailing directive flavour (float branch).
    uint8_t sel = size > 0 ? data[0] : 0;
    const uint8_t *rest = size > 0 ? data + 1 : data;
    size_t restLen = size > 0 ? size - 1 : 0;

    std::string s;
    // OBJ must reference an mtllib so getMaterialLib() runs. The name resolves
    // to the same in-memory magic file regardless (MemoryIOSystem fallback).
    s += "mtllib x\n";

    // Splice fuzz-controlled middle so mutations explore MTL branch states.
    // Keep it on its own lines so the OBJ parser skips unknown directives.
    for (size_t i = 0; i < restLen; ++i) {
        char c = (char)rest[i];
        // avoid injecting embedded NULs that would truncate the C-string hint;
        // the buffer passed to ReadFileFromMemory is length-based, so NULs are
        // fine inside the body — keep them to reach the embedded-NUL path.
        s += c;
    }

    // Ensure the body, as interpreted as MTL, ends exactly on the float
    // directive with nothing after it: this is the controlling condition
    // for getFloatValue running off m_DataItEnd.
    s += "\n";
    switch (sel & 1) {
        case 0: s += "Ns"; break; // specular exponent float branch
        case 1: s += "Ni"; break; // index-of-refraction float branch
    }
    // NO trailing newline / bytes: directive is the last content.
    return s;
}

static bool runOnce(const std::string &buf, bool useProps) {
    if (useProps) {
        aiPropertyStore *props = aiCreatePropertyStore();
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            buf.data(), (unsigned int)buf.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj", props);
        bool ok = (sc != nullptr);
        if (sc) aiReleaseImport(sc);
        if (props) aiReleasePropertyStore(props);
        return ok;
    } else {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
        return sc != nullptr;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size == 0) return 0;

    std::string buf = buildContainer(data, size);

    // ROUTE 1 (new): property-store-backed C entry point. Drive the same bytes
    // through aiImportFileFromMemoryWithProperties + aiCreatePropertyStore,
    // a path no accepted harness exercises. This reaches getMaterialLib ->
    // ObjFileMtlImporter::load -> getFloatValue via the Ns/Ni float branch.
    bool a = runOnce(buf, /*useProps=*/true);

    // ROUTE 2: the plain C++ Importer path, same bytes. If route 1 survived on a
    // fixed build, we now have a second, independent parse of identical input.
    bool b = runOnce(buf, /*useProps=*/false);

    // METAMORPHIC ORACLE: two independent fresh parses of the SAME bytes must
    // agree on whether a scene was produced. Any correct implementation is
    // deterministic here; a divergence reveals state leaking across the two
    // public entry points (e.g. a fix that patched one path's bounds check but
    // not the other, or left parse state inconsistent).
    if (a != b) {
        fprintf(stderr,
                "[oracle:parse-determinism] property-store path=%d vs plain path=%d disagree on scene production\n",
                (int)a, (int)b);
        std::abort();
    }

    return 0;
}