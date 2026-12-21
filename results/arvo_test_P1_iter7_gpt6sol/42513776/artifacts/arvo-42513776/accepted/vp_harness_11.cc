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
    for (unsigned int shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

std::vector<uint8_t> MakeBitmap3DS(const uint8_t *name, size_t nameSize,
                                   uint32_t bitmapChunkLength) {
    std::vector<uint8_t> file;
    file.reserve(18 + nameSize);

    // MAIN3DS -> EDIT3DS -> BIT_MAP. The enclosing lengths describe the
    // actual buffer; the bitmap chunk's declared length is independently
    // variable. No terminator is added to the fuzz-controlled name.
    Append16(file, 0x4d4d);
    Append32(file, static_cast<uint32_t>(18 + nameSize));
    Append16(file, 0x3d3d);
    Append32(file, static_cast<uint32_t>(12 + nameSize));
    Append16(file, 0x1100);
    Append32(file, bitmapChunkLength);
    file.insert(file.end(), name, name + nameSize);
    return file;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!data || size == 0 || size > 65536) {
        return 0;
    }

    // First enter the bitmap-name branch with consistent chunk lengths.
    // This public C entry point is distinct from the reference target's
    // C++ memory-import entry point.
    std::vector<uint8_t> file =
            MakeBitmap3DS(data, size, static_cast<uint32_t>(6 + size));
    const aiScene *scene = aiImportFileFromMemory(
            reinterpret_cast<const char *>(file.data()),
            static_cast<unsigned int>(file.size()), 0, "3ds");
    if (scene) {
        aiReleaseImport(scene);
    }

    // Exercise the same branch with an entirely fuzz-controlled declared
    // BIT_MAP length, including lengths inconsistent with the enclosing
    // chunks. The bitmap-name bytes and their termination remain controlled
    // by the original input.
    if (size >= 4) {
        const uint32_t declaredLength =
                static_cast<uint32_t>(data[0]) |
                (static_cast<uint32_t>(data[1]) << 8) |
                (static_cast<uint32_t>(data[2]) << 16) |
                (static_cast<uint32_t>(data[3]) << 24);
        file = MakeBitmap3DS(data, size, declaredLength);
        Assimp::Importer importer;
        importer.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");
    }

    // Preserve the recorded seed's unmodified (data, size) mapping, but
    // specify the MD5 format rather than autodetecting unrelated importers.
    // Disable post-processing so findings stay in parser paths.
    Assimp::Importer importer;
    importer.ReadFileFromMemory(data, size, 0, "md5mesh");
    return 0;
}