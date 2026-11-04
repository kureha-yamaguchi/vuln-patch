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

// H10: Discreet3DSImporter::ReadChunk.
// Root cause (sibling class): a length/size field trusted straight from the
// file. In ReadChunk the loader does `pcOut->Size - sizeof(Chunk)` with
// unsigned arithmetic; when Size < sizeof(Chunk) (which is 6: 2-byte Flag +
// 4-byte Size) the subtraction underflows to a huge unsigned value and the
// bounds comparison against GetRemainingSize() can be defeated.
//
// This harness opens a NEW ROUTE into the region: it drives the 3DS binary
// dialect via ReadFileFromMemory with the "3ds" hint, building a minimal 3DS
// container in-harness (primary chunk magic 0x4D4D) and splicing the
// fuzzer-controlled bytes directly into a nested chunk's Flag/Size fields so
// the underflow-prone subtraction sees fuzzer-chosen values, including Size
// values below the header size.
//
// We hand the whole mutable byte range to the fuzzer for the inner chunk
// header and payload — no clamping of the Size field to "safe" values.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // We need at least a few bytes to carve the inner chunk header fields.
    if (size < 6) {
        return 0;
    }

    // Carve the inner chunk header (Flag:2, Size:4) explicitly from the first
    // 6 fuzz bytes, giving libFuzzer the entire range (no clamping).
    uint16_t innerFlag = (uint16_t)(data[0] | (data[1] << 8));
    uint32_t innerSize = (uint32_t)(data[2]        |
                                    (data[3] << 8) |
                                    (data[4] << 16)|
                                    ((uint32_t)data[5] << 24));

    const uint8_t *payload = data + 6;
    size_t payloadLen = size - 6;

    // Build a minimal, well-formed-enough 3DS container:
    //   primary chunk: Flag=0x4D4D, Size=<whole file>
    //   nested chunk : Flag=innerFlag, Size=innerSize  (fuzzer controlled)
    //   followed by  : the remaining fuzz payload as nested chunk body
    //
    // The primary chunk Size is set to the total container length so the
    // top-level read proceeds; the nested chunk's Size is intentionally left
    // fuzzer-controlled so that values below sizeof(Chunk)=6 exercise the
    // unsigned underflow in ReadChunk.
    std::vector<uint8_t> buf;
    buf.reserve(12 + payloadLen);

    // --- primary chunk header ---
    const uint16_t PRIMARY = 0x4D4D;
    size_t totalLen = 6 /*primary hdr*/ + 6 /*inner hdr*/ + payloadLen;

    buf.push_back((uint8_t)(PRIMARY & 0xFF));
    buf.push_back((uint8_t)((PRIMARY >> 8) & 0xFF));
    buf.push_back((uint8_t)(totalLen & 0xFF));
    buf.push_back((uint8_t)((totalLen >> 8) & 0xFF));
    buf.push_back((uint8_t)((totalLen >> 16) & 0xFF));
    buf.push_back((uint8_t)((totalLen >> 24) & 0xFF));

    // --- nested chunk header (fuzzer-controlled Flag/Size) ---
    buf.push_back((uint8_t)(innerFlag & 0xFF));
    buf.push_back((uint8_t)((innerFlag >> 8) & 0xFF));
    buf.push_back((uint8_t)(innerSize & 0xFF));
    buf.push_back((uint8_t)((innerSize >> 8) & 0xFF));
    buf.push_back((uint8_t)((innerSize >> 16) & 0xFF));
    buf.push_back((uint8_t)((innerSize >> 24) & 0xFF));

    // --- nested chunk body ---
    buf.insert(buf.end(), payload, payload + payloadLen);

    try {
        Importer importer;
        // New route: 3DS binary dialect via explicit hint.
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality, "3ds");
        (void)sc;
    } catch (...) {
        return 0;
    }

    return 0;
}