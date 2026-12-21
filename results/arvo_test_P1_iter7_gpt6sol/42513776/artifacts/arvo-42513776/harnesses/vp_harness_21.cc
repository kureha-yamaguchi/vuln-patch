#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

void Append16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void Append32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

void Set32(std::vector<uint8_t> &out, size_t offset, uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) {
        out[offset + i] = static_cast<uint8_t>(value >> (8 * i));
    }
}

void Import3DS(const std::vector<uint8_t> &file) {
    Assimp::Importer importer;
    importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 7 || size > 16384) {
        return 0;
    }

    aiLogStream stream =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    // A complete main chunk and version chunk put the next, incomplete
    // header directly in the main chunk's nested-chunk parser.
    std::vector<uint8_t> file;
    file.reserve(32);
    Append16(file, 0x4d4d);
    Append32(file, 0);  // Filled with the actual main-chunk length.
    Append16(file, 0x0002);
    Append32(file, 10);
    Append32(file, 3);

    // Exercise every physically truncated header length, including a header
    // with its flag and only the first three bytes of its declared size.
    const size_t partial = 1 + (data[6] % 5);
    file.insert(file.end(), data, data + partial);
    Set32(file, 2, static_cast<uint32_t>(file.size()));
    Import3DS(file);

    // Reach the same header read through the editor chunk's child parser.
    file.resize(16);
    Append16(file, 0x3d3d);
    const size_t editorSizeOffset = file.size();
    Append32(file, 0);
    file.insert(file.end(), data, data + partial);
    Set32(file, editorSizeOffset,
          static_cast<uint32_t>(file.size() - 16));
    Set32(file, 2, static_cast<uint32_t>(file.size()));
    Import3DS(file);

    // With a complete nested header, its four-byte declared length remains
    // entirely fuzz-controlled; the remaining bytes are unmodified payload.
    file.resize(22);
    file.insert(file.end(), data, data + 6);
    file.insert(file.end(), data + 7, data + size);
    Set32(file, editorSizeOffset,
          static_cast<uint32_t>(file.size() - 16));
    Set32(file, 2, static_cast<uint32_t>(file.size()));
    Import3DS(file);

    aiDetachLogStream(&stream);
    return 0;
}