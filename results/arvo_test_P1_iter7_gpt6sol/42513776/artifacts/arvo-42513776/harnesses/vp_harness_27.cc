#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 65536) {
        return 0;
    }

    static aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // Put the unmodified fuzz bytes in the camera header. Its first byte
    // also controls what follows the version number; embedded line endings
    // can change where the parser believes either header line ends.
    std::string cameraText = "MD5Version 10";
    cameraText.push_back(static_cast<char>(data[0]));
    cameraText += "\ncommandline ";
    cameraText.append(reinterpret_cast<const char *>(data), size);
    cameraText +=
            "\nnumFrames 1\n"
            "frameRate 24\n"
            "numCuts 0\n"
            "cuts {\n}\n"
            "camera {\n"
            "( 0 0 0 ) ( 0 0 0 ) 90\n"
            "}\n";

    Assimp::Importer cameraImporter;
    const aiScene *camera = cameraImporter.ReadFileFromMemory(
            cameraText.data(), cameraText.size(), 0, "md5camera");
    if (camera) {
        cameraImporter.ApplyPostProcessing(
                aiProcessPreset_TargetRealtime_Quality);
    }

    // Preserve the seed's original byte-to-buffer mapping while selecting
    // the sibling camera-file route rather than the mesh-file route.
    Assimp::Importer rawCameraImporter;
    rawCameraImporter.ReadFileFromMemory(data, size, 0, "md5camera");

    aiDetachLogStream(&stream);
    return 0;
}