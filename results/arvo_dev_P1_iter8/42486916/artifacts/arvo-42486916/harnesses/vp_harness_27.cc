#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using namespace Assimp;

static void put16(std::vector<unsigned char> &v, uint32_t x) {
    v.push_back((unsigned char)(x & 0xFF));
    v.push_back((unsigned char)((x >> 8) & 0xFF));
}

static void put32(std::vector<unsigned char> &v, uint32_t x) {
    v.push_back((unsigned char)(x & 0xFF));
    v.push_back((unsigned char)((x >> 8) & 0xFF));
    v.push_back((unsigned char)((x >> 16) & 0xFF));
    v.push_back((unsigned char)((x >> 24) & 0xFF));
}

// Build a 3DS container: primary chunk 0x4D4D whose Size covers the whole
// buffer, followed by a nested chunk whose Flag/Size come straight from the
// fuzz bytes (full range, unclamped -> Size may be < sizeof(Chunk) and
// underflow 'Size - sizeof(Chunk)' in Discreet3DSImporter::ReadChunk).
static void Drive3DS(const uint8_t *data, size_t size) {
    uint16_t innerFlag = 0x3D3D; // default: editor chunk
    uint32_t innerSize = 0;
    size_t off = 0;
    if (size >= 2) {
        innerFlag = (uint16_t)(data[0] | (data[1] << 8));
        off = 2;
    }
    if (size >= 6) {
        innerSize = (uint32_t)data[2] | ((uint32_t)data[3] << 8) |
                    ((uint32_t)data[4] << 16) | ((uint32_t)data[5] << 24);
        off = 6;
    }
    const uint8_t *payload = data + off;
    size_t payloadLen = size - off;
    if (payloadLen > 4096) payloadLen = 4096;

    std::vector<unsigned char> buf;
    buf.reserve(12 + payloadLen + 16);
    const uint32_t total = (uint32_t)(6 + 6 + payloadLen);
    put16(buf, 0x4D4D);
    put32(buf, total);
    put16(buf, innerFlag);
    put32(buf, innerSize);
    buf.insert(buf.end(), payload, payload + payloadLen);
    // pad so the 3DS loader's minimum-size checks pass
    while (buf.size() < 16) buf.push_back(0);

    const aiScene *sc = aiImportFileFromMemory(
        reinterpret_cast<const char *>(buf.data()),
        (unsigned int)buf.size(), 0, "3ds");
    if (sc) {
        aiReleaseImport(sc);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t dataSize) {
    if (data == nullptr || dataSize == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // 1) New route: same bytes spliced into a 3DS chunk container, driven
    //    through the C API's plain in-memory entry point.
    Drive3DS(data, dataSize);

    // 2) Anchor: reference harness mapping, unchanged. Skip XML-shaped inputs
    //    to stay away from the unrelated irrXML/AMF parser bug.
    if (memchr(data, '<', dataSize) == nullptr) {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(data, dataSize,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}