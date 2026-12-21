#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <assimp/ParsingUtils.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace {

uint32_t ReadLE32(const uint8_t *p) {
    return uint32_t(p[0]) |
           (uint32_t(p[1]) << 8) |
           (uint32_t(p[2]) << 16) |
           (uint32_t(p[3]) << 24);
}

void AppendLE16(std::vector<uint8_t> &out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void AppendLE32(std::vector<uint8_t> &out, uint32_t value) {
    for (unsigned shift = 0; shift < 32; shift += 8) {
        out.push_back(static_cast<uint8_t>(value >> shift));
    }
}

void AppendChunkHeader(std::vector<uint8_t> &out, uint16_t id,
                       uint32_t length) {
    AppendLE16(out, id);
    AppendLE32(out, length);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 13 || size > 65536) {
        return 0;
    }

    aiLogStream log =
            aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&log);

    // Keep the PoC's bytes intact as the object name. In particular, do not
    // append a NUL: the object-name scan must encounter the actual file end.
    const uint32_t objectSize = static_cast<uint32_t>(6 + size);
    const uint32_t editSize = 6 + objectSize;
    const uint32_t mainSize = 6 + editSize;

    uint32_t declaredObjectSize = objectSize;
    uint32_t declaredEditSize = editSize;
    uint32_t declaredMainSize = mainSize;

    // The PoC selects well-formed enclosing lengths. Other selector values
    // expose each complete, unbounded fuzz-controlled chunk-length field.
    switch (data[0] & 3) {
    case 0: declaredObjectSize = ReadLE32(data + 1); break;
    case 2: declaredEditSize = ReadLE32(data + 5); break;
    case 3: declaredMainSize = ReadLE32(data + 9); break;
    default: break;
    }

    std::vector<uint8_t> file;
    file.reserve(mainSize);
    AppendChunkHeader(file, 0x4d4d, declaredMainSize);
    AppendChunkHeader(file, 0x3d3d, declaredEditSize);
    AppendChunkHeader(file, 0x4000, declaredObjectSize);
    file.insert(file.end(), data, data + size);

    // Exercise the 3DS object-name scan before the recorded MD5 route.
    // No post-processing is needed to reach ParseObjectChunk.
    Assimp::Importer objectImporter;
    objectImporter.ReadFileFromMemory(file.data(), file.size(), 0, "3ds");

    // TokenMatch is the parser's real header recognizer. Use it to reserve
    // the unchanged input-to-API mapping for inputs that select MD5.
    std::string header(reinterpret_cast<const char *>(data), size);
    char *cursor = &header[0];
    if (Assimp::TokenMatch(cursor, "MD5Version", 10)) {
        Assimp::Importer anchorImporter;
        anchorImporter.ReadFileFromMemory(data, size, 0, nullptr);
    }

    aiDetachLogStream(&log);
    return 0;
}