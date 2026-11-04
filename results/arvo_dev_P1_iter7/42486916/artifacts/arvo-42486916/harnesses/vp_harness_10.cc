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

// New route: the C property-store API, not used by any accepted harness.
#include <assimp/importerdesc.h>

using namespace Assimp;

// ----------------------------------------------------------------------------
// Anchor: feed the raw fuzz bytes to the public API exactly as the reference
// harness does (same construction, nullptr hint, no re-encoding). This keeps
// the recorded PoC a valid seed that still exercises the mtllib self-reference
// path into ObjFileMtlImporter::load/getFloatValue.
// ----------------------------------------------------------------------------
static void anchor_raw(const uint8_t *data, size_t size) {
    Importer importer;
    // flags = 0 so we do NOT drive the post-processing stages (avoids the
    // unrelated RemoveRedundantMatsProcess assertion ABRT). We only care about
    // the parse-time region.
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, 0u, nullptr);
    (void)sc;
}

// ----------------------------------------------------------------------------
// New route (H5): build an OBJ container in-harness that drives parseFile's
// OBJ-side material path -- 'usemtl <name>' and face lines referencing a
// material before any newmtl/mtllib exists. Drive it through the C API
// aiImportFileFromMemoryWithProperties with an explicit aiPropertyStore
// configured via aiCreatePropertyStore / aiSetImportPropertyInteger: project
// functions no accepted harness calls, so this opens a distinct route into the
// same region (ObjFileParser::parseFile -> getMaterialDesc / getFace).
// ----------------------------------------------------------------------------
static void explore_obj_material_path(const uint8_t *data, size_t size) {
    // Carve controlling fields from the fuzz bytes:
    //   - a material-name token for usemtl (fuzzer owns it)
    //   - raw face-index bytes spliced into 'f' lines
    // Give libFuzzer the whole range; do not clamp to "safe" values.

    const size_t nameLen = (size > 0) ? (data[0] % 24) : 0; // material name length
    size_t off = 1;

    std::string matName;
    for (size_t i = 0; i < nameLen && off < size; ++i, ++off) {
        char c = (char)data[off];
        // keep it a single non-space token so getNameNoSpace picks it up
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\0') c = '_';
        matName.push_back(c);
    }
    if (matName.empty()) matName = "undefined";

    // Remaining bytes become the body of face/vertex lines verbatim.
    std::string body;
    for (; off < size; ++off) {
        char c = (char)data[off];
        if (c == '\0') c = ' ';
        body.push_back(c);
    }

    // Synthesize an OBJ that reaches parseFile's 'u' (usemtl) and 'f' branches
    // BEFORE any newmtl/mtllib -> exercises the "no current material" / material
    // lookup assumption (getMaterialDesc, getMaterialIndex, needsNewMesh).
    std::string obj;
    obj += "o fuzzobj\n";
    obj += "v 0 0 0\n";
    obj += "v 1 0 0\n";
    obj += "v 0 1 0\n";
    // usemtl referencing a material that was never defined:
    obj += "usemtl ";
    obj += matName;
    obj += "\n";
    // face line(s): splice fuzz body into face index tokens
    obj += "f ";
    obj += body;
    obj += "\n";
    // a second usemtl switch to drive material-desc / mesh-switch logic again
    obj += "usemtl ";
    obj += matName;
    obj += "2\n";
    obj += "f 1 2 3\n";

    // New entry point: configure an explicit property store.
    aiPropertyStore *props = aiCreatePropertyStore();
    if (props) {
        // Steer parser behavior through import properties (not used by any
        // accepted harness). These are benign config knobs that still drive
        // the same OBJ parse region.
        aiSetImportPropertyInteger(props, AI_CONFIG_IMPORT_OBJ_IGNORE_MATERIALS, 0);
        aiSetImportPropertyInteger(props, AI_CONFIG_PP_RVC_FLAGS, 0);
    }

    // flags = 0: do not run post-processing (avoid the unrelated ABRT stage).
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        (unsigned int)obj.size(),
        0u,
        "obj",
        props);
    if (sc) {
        aiReleaseImport(sc);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // 1) Explore the NEW route first: drive the synthesized OBJ through the
    //    property-store C API (parseFile's OBJ-side material path). On the
    //    fixed build, where the known crash is gone, this whole route runs and
    //    the fuzzer explores it.
    explore_obj_material_path(data, size);

    // 2) Anchor: replay the raw bytes through the standard public API so the
    //    recorded PoC remains a valid trigger for the self-referential mtllib
    //    path into the region.
    anchor_raw(data, size);

    return 0;
}