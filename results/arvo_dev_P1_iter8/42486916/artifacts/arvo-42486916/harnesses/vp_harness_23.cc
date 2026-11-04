#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H10: Discreet3DSImporter::ReadChunk sibling.
//
// Root cause class: a length field trusted from the file.
//   if (pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize())
// With Size (uint32) read straight from the file and sizeof(Chunk)==6, the
// unsigned subtraction underflows when Size < 6, producing a huge value. The
// comparison that is meant to reject oversize chunks can then be bypassed
// (or succeed spuriously), and later chunk walking trusts Size.
//
// This harness builds a real 3DS container in-memory so the fuzzer starts
// *inside* the 3DS dialect (a brand-new route: hint "3ds", the 3DS loader,
// ReadChunk's trusted-length path) instead of the OBJ/MTL path the rest of
// the set already covers. The chunk Size/Flag bytes are carved from the
// fuzz input and handed to libFuzzer un-clamped so it can drive the
// underflow boundary (Size == 0..5).

static void put16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back((uint8_t)(v & 0xff));
    b.push_back((uint8_t)((v >> 8) & 0xff));
}
static void put32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((uint8_t)(v & 0xff));
    b.push_back((uint8_t)((v >> 8) & 0xff));
    b.push_back((uint8_t)((v >> 16) & 0xff));
    b.push_back((uint8_t)((v >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 8) {
        return 0;
    }

    // Carve the controlling fields explicitly from the head of the fuzz input.
    // These drive the nested chunk's Flag and Size (the trusted length).
    uint16_t nestedFlag =
        (uint16_t)(data[0] | ((uint16_t)data[1] << 8));
    uint32_t nestedSize =
        (uint32_t)data[2] |
        ((uint32_t)data[3] << 8) |
        ((uint32_t)data[4] << 16) |
        ((uint32_t)data[5] << 24);

    const uint8_t *payload = data + 6;
    size_t payloadLen = size - 6;

    // Build a 3DS file:
    //   CHUNK_MAIN (0x4D4D) [primary magic] containing a nested chunk whose
    //   Flag/Size come straight from the fuzz bytes (Size may be < 6 -> the
    //   trusted-length underflow path in ReadChunk).
    std::vector<uint8_t> chunk;

    // Nested chunk header with fuzzer-controlled Flag + Size.
    std::vector<uint8_t> nested;
    put16(nested, nestedFlag);
    put32(nested, nestedSize);
    // Append remaining fuzz bytes as nested chunk body so the reader has
    // something to walk into after the (possibly degenerate) header.
    nested.insert(nested.end(), payload, payload + payloadLen);

    // Primary chunk: magic 0x4D4D, Size = total length of the primary chunk.
    const uint16_t CHUNK_MAIN = 0x4D4D;
    uint32_t primarySize = (uint32_t)(2 + 4 + nested.size());
    put16(chunk, CHUNK_MAIN);
    put32(chunk, primarySize);
    chunk.insert(chunk.end(), nested.begin(), nested.end());

    try {
        Importer importer;
        // Route in through the 3DS dialect explicitly via the hint.
        const aiScene *sc = importer.ReadFileFromMemory(
            chunk.data(), chunk.size(),
            aiProcessPreset_TargetRealtime_Quality, "3ds");
        (void)sc;
    } catch (...) {
        return 0;
    }

    return 0;
}