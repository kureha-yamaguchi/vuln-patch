#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace Assimp;

static void ImportWithProps(const uint8_t *data, size_t size, const char *hint,
                            int noAutoLoad, unsigned int flags) {
    aiPropertyStore *props = aiCreatePropertyStore();
    if (!props) return;
    // AI_CONFIG_IMPORT_MD5_NO_ANIM_AUTOLOAD
    aiSetImportPropertyInteger(props, "IMPORT_MD5_NO_ANIM_AUTOLOAD", noAutoLoad);
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data), (unsigned int)size, flags, hint, props);
    if (sc) {
        aiReleaseImport(sc);
    }
    aiReleasePropertyStore(props);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    if (!data || dataSize == 0 || dataSize > 0x7fffffffu) return 0;

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    const unsigned int flags = aiProcess_ValidateDataStructure;

    // New route: C API with a property store, forcing the MD5 mesh part
    // explicitly via the extension hint and the no-autoload option.
    ImportWithProps(data, dataSize, "md5mesh", 1, flags);

    // Sibling MD5 parts: anim and camera loaders also construct MD5Parser
    // and run ParseHeader / SkipSpacesAndLineEnd on the same bytes.
    ImportWithProps(data, dataSize, "md5anim", 1, flags);
    ImportWithProps(data, dataSize, "md5camera", 0, flags);

    // Autoload branch: mesh + anim loaded from the same memory stream.
    ImportWithProps(data, dataSize, "md5mesh", 0,
                    aiProcessPreset_TargetRealtime_Quality);

    // Finally the generic C++ route with format autodetection.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, dataSize,
                                    aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    aiDetachLogStream(&stream);
    return 0;
}