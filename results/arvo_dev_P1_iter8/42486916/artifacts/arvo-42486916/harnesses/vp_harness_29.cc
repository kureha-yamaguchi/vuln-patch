#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H10 route: drive the raw PoC bytes into the 3DS binary dialect so that
// Discreet3DSImporter::ReadChunk sees a chunk whose Size field is smaller
// than sizeof(Discreet3DS::Chunk) (6 bytes). The unsigned subtraction
// pcOut->Size - sizeof(Chunk) underflows, and the comparison against
// GetRemainingSize can be bypassed -- the same "trusted length from file"
// assumption class the OBJ/MTL iterator-end defect belongs to.
//
// We build the 3DS container IN THE HARNESS: primary magic 0x4D4D with a
// nested chunk whose Flag/Size bytes are carved directly from the fuzz
// bytes (unclamped), then force the "3ds" hint so the library starts
// inside the right dialect instead of auto-detecting an unrelated parser
// (OpenGEX / AMF / XML) from arbitrary bytes.

static void put_u16(std::string &s, unsigned x) {
    s.push_back((char)(unsigned char)(x & 0xFF));
    s.push_back((char)(unsigned char)((x >> 8) & 0xFF));
}
static void put_u32(std::string &s, unsigned x) {
    s.push_back((char)(unsigned char)(x & 0xFF));
    s.push_back((char)(unsigned char)((x >> 8) & 0xFF));
    s.push_back((char)(unsigned char)((x >> 16) & 0xFF));
    s.push_back((char)(unsigned char)((x >> 24) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    // Carve the controlling fields for the nested chunk from the fuzz bytes.
    // These are the "trusted length from file" values we want to range over.
    unsigned nestedFlag = (unsigned)data[0] | ((unsigned)data[1] << 8);
    unsigned nestedSize = (unsigned)data[2] | ((unsigned)data[3] << 8) |
                          ((unsigned)data[4] << 16) | ((unsigned)data[5] << 24);

    // The payload that follows the nested chunk header is the remainder of
    // the fuzz bytes -- give the parser real content to walk.
    const uint8_t *payload = data + 6;
    size_t payloadLen = size - 6;

    // Build the 3DS container.
    std::string buf;

    // --- Primary chunk (CHUNK_MAIN = 0x4D4D) ---
    put_u16(buf, 0x4D4D);
    // placeholder for primary size, patched after building body
    size_t primarySizePos = buf.size();
    put_u32(buf, 0);

    // --- Nested chunk with fuzzer-controlled Flag / Size (unclamped) ---
    put_u16(buf, nestedFlag & 0xFFFF);
    put_u32(buf, nestedSize);

    // Append the payload bytes as the nested chunk body.
    buf.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Patch the primary chunk size to the real length.
    unsigned total = (unsigned)buf.size();
    buf[primarySizePos + 0] = (char)(unsigned char)(total & 0xFF);
    buf[primarySizePos + 1] = (char)(unsigned char)((total >> 8) & 0xFF);
    buf[primarySizePos + 2] = (char)(unsigned char)((total >> 16) & 0xFF);
    buf[primarySizePos + 3] = (char)(unsigned char)((total >> 24) & 0xFF);

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    try {
        Importer importer;
        // Force the 3DS dialect via the hint so detection does not route the
        // bytes into an unrelated parser subsystem.
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality, "3ds");
        (void)sc;
    } catch (...) {
        aiDetachLogStream(&stream);
        return 0;
    }

    aiDetachLogStream(&stream);
    return 0;
}