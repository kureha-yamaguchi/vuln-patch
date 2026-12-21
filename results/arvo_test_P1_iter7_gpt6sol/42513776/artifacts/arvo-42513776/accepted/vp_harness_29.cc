#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0 || size > 32768) {
        return 0;
    }

    // Exercise the camera importer and a distinct post-import validation mode
    // before the raw seed can reach the previously observed header crash.
    std::string camera =
        "MD5Version 10\n"
        "commandline \"";
    camera.append(reinterpret_cast<const char *>(data), size);
    camera +=
        "\"\n"
        "numFrames 1\n"
        "frameRate 24\n"
        "numCuts 0\n"
        "cuts {\n"
        "}\n"
        "camera {\n"
        "( 0 0 0 ) ( 0 0 0 ) 90\n"
        "}\n";

    Assimp::Importer importer;
    importer.ReadFileFromMemory(camera.data(), camera.size(), 0, "md5camera");
    importer.ApplyPostProcessing(aiProcess_ValidateDataStructure);

    // Preserve the recorded seed's unmodified bytes-to-API mapping while
    // selecting the sibling MD5 camera route.
    importer.ReadFileFromMemory(data, size, 0, "md5camera");
    return 0;
}