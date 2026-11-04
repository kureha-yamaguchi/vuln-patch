#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/Exporter.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // the recorded PoC was shaped for ReadFileFromMemory(data, size,
    // aiProcessPreset_TargetRealtime_Quality, nullptr). Any change to this
    // call (flags, prefix, encoding) turns the PoC into noise.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    if (sc == nullptr) {
        return 0;
    }

    // H2: drive the SAME imported scene (whose faces may reference vertex
    // indices beyond mNumVertices) into Assimp::ExportSceneObj. The OBJ
    // exporter walks aiMesh faces and indexes vertex arrays by mIndices,
    // making the same "face index is a valid vertex index" assumption that
    // FBXExporter::WriteObjects makes. If that assumption is violated the
    // overflow happens here, on a different (untouched) fix site.
    //
    // We use ExportToBlob so no temp files are needed; the Exporter does not
    // take ownership of the scene, so we must not free it ourselves (the
    // Importer owns it).
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "obj");
    }

    // Anchor: also run the original FBX export route so the recorded PoC
    // still reaches FBXExporter::WriteObjects through this harness, keeping
    // the seed meaningful and letting mutations explore around it.
    {
        Exporter exporter;
        exporter.ExportToBlob(sc, "fbx");
    }

    return 0;
}