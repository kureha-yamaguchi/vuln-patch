#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

void Append16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Append32(std::vector<uint8_t>& out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8)
        out.push_back(static_cast<uint8_t>(value >> shift));
}

void AppendChunk(std::vector<uint8_t>& out, uint16_t id, uint32_t length) {
    Append16(out, id);
    Append32(out, length);
}

uint32_t Read32(const uint8_t* data, size_t size, size_t offset) {
    uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        if (offset + i < size)
            value |= static_cast<uint32_t>(data[offset + i]) << (8 * i);
    }
    return value;
}

std::vector<uint8_t> Make3DS(const uint8_t* name, size_t nameSize,
                             uint32_t mainLength, uint32_t editLength,
                             uint32_t bitmapLength) {
    std::vector<uint8_t> file;
    file.reserve(18 + nameSize);
    AppendChunk(file, 0x4d4d, mainLength);
    AppendChunk(file, 0x3d3d, editLength);
    AppendChunk(file, 0x1100, bitmapLength);
    file.insert(file.end(), name, name + nameSize);
    return file;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 65536)
        return 0;

    aiLogStream log =
        aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&log);

    // A well-formed path to the background-bitmap branch. The complete
    // fuzz input is the bitmap name; it need not contain a terminating NUL.
    const uint32_t bitmapLength = static_cast<uint32_t>(6 + size);
    const uint32_t editLength = bitmapLength + 6;
    const uint32_t mainLength = editLength + 6;
    const std::vector<uint8_t> bitmap =
        Make3DS(data, size, mainLength, editLength, bitmapLength);

    {
        Assimp::Importer importer;
        importer.ReadFileFromMemory(bitmap.data(), bitmap.size(), 0, "3ds");

        // Independently fuzz all three declared chunk lengths without
        // restricting them to the bytes available in the container.
        const size_t nameOffset = size < 12 ? size : 12;
        const std::vector<uint8_t> variableLengths =
            Make3DS(data + nameOffset, size - nameOffset,
                    Read32(data, size, 0),
                    Read32(data, size, 4),
                    Read32(data, size, 8));
        importer.ReadFileFromMemory(variableLengths.data(),
                                    variableLengths.size(), 0, "3ds");
    }

    // Exercise the same bitmap through the separate public C import route.
    const aiScene* cScene = aiImportFileFromMemory(
        reinterpret_cast<const char*>(bitmap.data()),
        static_cast<unsigned int>(bitmap.size()), 0, "3ds");
    if (cScene)
        aiReleaseImport(cScene);

    // Preserve the reference target's original bytes-to-API mapping so its
    // recorded MD5 input remains an effective seed.
    Assimp::Importer anchorImporter;
    anchorImporter.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);

    aiDetachLogStream(&log);
    return 0;
}