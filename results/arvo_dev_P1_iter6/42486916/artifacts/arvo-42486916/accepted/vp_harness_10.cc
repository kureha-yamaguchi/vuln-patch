#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H7: Discreet3DSImporter::ReadChunk — parallel sibling loader.
//
// Root cause under test: a file-supplied length is trusted without a lower
// bound. In the OBJ MTL path this is the "current material may be NULL"
// assumption; the analogous 3DS site does unsigned arithmetic
//   pcOut->Size - sizeof(Discreet3DS::Chunk) > stream->GetRemainingSize()
// where pcOut->Size is a file-supplied 32-bit value. When Size < sizeof(Chunk)
// the subtraction wraps to a huge value and the "Chunk is too large" guard is
// bypassed, letting the parser continue with a bogus (tiny) chunk size.
//
// This harness:
//   1) Anchors on the recorded PoC byte-to-API mapping: it passes (data,size)
//      straight to ReadFileFromMemory with a hint, exactly like the reference
//      harness, so the seed PoC still reaches the OBJ MTL region unchanged
//      (the default-route branch below drives that).
//   2) Explores the 3DS container route: it synthesises a 3DS file whose
//      chunk Size/Flag fields are carved directly from the fuzz bytes and left
//      unclamped, so the fuzzer can drive the ReadChunk underflow.
//
// The container-selection byte lets the fuzzer pick which route it drives. The
// PoC (which starts with ' ' = 0x20) maps to the anchor route, keeping the seed
// valid; mutations flip into the 3DS route.

static void run_once(const uint8_t *buf, size_t len, const char *hint) {
    Importer importer;
    importer.ReadFileFromMemory(buf, len,
        aiProcessPreset_TargetRealtime_Quality, hint);
    // Scene (if any) is owned by importer; nothing to free.
}

// Build a minimal 3DS file:
//   outer MAIN chunk 0x4D4D with a 6-byte header
//   one nested child chunk whose 16-bit id/Flag and 32-bit Size come from fuzz.
// We deliberately let the nested Size be < 6 so Size - sizeof(Chunk) underflows.
static std::vector<uint8_t> build_3ds(const uint8_t *data, size_t size) {
    // Carve controlling fields from the first bytes.
    // child id (2 bytes), child size (4 bytes) are the fuzzer-owned header.
    uint16_t childId = 0x0002; // default: a plausible version chunk
    uint32_t childSize = 0;    // default: 0 -> underflow on Size - 6
    const uint8_t *payload = data;
    size_t payloadLen = size;

    if (size >= 6) {
        childId = (uint16_t)(data[0] | (data[1] << 8));
        childSize = (uint32_t)(data[2] | (data[3] << 8) |
                               (data[4] << 16) | (data[5] << 24));
        payload = data + 6;
        payloadLen = size - 6;
    }

    std::vector<uint8_t> out;
    out.reserve(payloadLen + 32);

    // Nested child chunk: id (2) + size (4) + payload.
    std::vector<uint8_t> child;
    child.push_back((uint8_t)(childId & 0xFF));
    child.push_back((uint8_t)((childId >> 8) & 0xFF));
    child.push_back((uint8_t)(childSize & 0xFF));
    child.push_back((uint8_t)((childSize >> 8) & 0xFF));
    child.push_back((uint8_t)((childSize >> 16) & 0xFF));
    child.push_back((uint8_t)((childSize >> 24) & 0xFF));
    for (size_t i = 0; i < payloadLen; ++i)
        child.push_back(payload[i]);

    // Outer MAIN chunk 0x4D4D with a (correct) total size so the top-level
    // read proceeds and descends into the fuzzer-controlled child.
    uint32_t mainSize = (uint32_t)(6 + child.size());
    out.push_back(0x4D);
    out.push_back(0x4D);
    out.push_back((uint8_t)(mainSize & 0xFF));
    out.push_back((uint8_t)((mainSize >> 8) & 0xFF));
    out.push_back((uint8_t)((mainSize >> 16) & 0xFF));
    out.push_back((uint8_t)((mainSize >> 24) & 0xFF));
    out.insert(out.end(), child.begin(), child.end());
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size == 0) {
        return 0;
    }

    // Route selector: the recorded PoC begins with 0x20 (' '), which must stay
    // on the anchor route so the seed keeps reaching the OBJ MTL region. Only a
    // small set of leading-byte values divert into the 3DS exploration route,
    // and those take the *remaining* bytes (after the selector) as payload.
    const uint8_t sel = data[0];

    if (sel == 0x33 /* '3' */ || sel == 0x44 /* 'D' */) {
        // 3DS container exploration route: fields carved from fuzz, unclamped.
        const uint8_t *body = data + 1;
        size_t bodyLen = size - 1;
        std::vector<uint8_t> threeDS = build_3ds(body, bodyLen);
        run_once(threeDS.data(), threeDS.size(), "3ds");
        return 0;
    }

    // Anchor route: identical byte-to-API mapping as the reference harness.
    // Passing nullptr hint lets the importer sniff the format (OBJ via mtllib),
    // so the recorded PoC reaches ObjFileMtlImporter::getFloatValue unchanged.
    run_once(data, size, nullptr);
    return 0;
}