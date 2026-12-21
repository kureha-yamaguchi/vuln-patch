#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

void AppendLE16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void AppendLE32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

void WriteLE32(std::vector<uint8_t> &out, size_t offset, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

uint32_t ReadLE32(const uint8_t *data, size_t size) {
    uint32_t value = 0;
    for (size_t i = 0; i < 4 && i < size; ++i) {
        value |= static_cast<uint32_t>(data[i]) << (8 * i);
    }
    return value;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 8192) {
        return 0;
    }

    // MAIN3DS -> EDIT3DS -> BIT_MAP. The original input bytes are used
    // unchanged as the bitmap name, including any embedded or missing NUL.
    std::vector<uint8_t> file;
    file.reserve(18 + size);
    AppendLE16(file, 0x4d4d);
    AppendLE32(file, static_cast<uint32_t>(18 + size));
    AppendLE16(file, 0x3d3d);
    AppendLE32(file, static_cast<uint32_t>(12 + size));
    AppendLE16(file, 0x1100);
    AppendLE32(file, static_cast<uint32_t>(6 + size));
    file.insert(file.end(), data, data + size);

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    Assimp::Importer importer;

    // Enter the background-bitmap branch with structurally valid chunk
    // boundaries before testing a separately fuzz-controlled chunk length.
    importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // Exercise the same constructed input through the public C entry point.
    const aiScene *scene = aiImportFileFromMemory(
            reinterpret_cast<const char *>(file.data()),
            static_cast<unsigned int>(file.size()), 0, "3ds");
    if (scene) {
        aiReleaseImport(scene);
    }

    // Do not constrain the declared bitmap length to the available bytes.
    // The outer chunks remain navigable so this field can be tested directly.
    WriteLE32(file, 14, ReadLE32(data, size));
    importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // Preserve the PoC's direct bytes-to-memory-import mapping. Disable
    // post-processing so unrelated material-removal failures are not driven.
    importer.ReadFileFromMemory(data, size, 0, nullptr);

    aiDetachLogStream(&stream);
    return 0;
}