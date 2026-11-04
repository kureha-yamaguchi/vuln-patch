#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H10: Discreet3DSImporter::ReadChunk
//
// Root cause (parallel site): ReadChunk reads a 16-bit Flag and 32-bit Size
// straight from the file, then computes
//     pcOut->Size - sizeof(Discreet3DS::Chunk)
// with UNSIGNED arithmetic. When Size < sizeof(Chunk) (==6) this underflows to
// a huge value, and the subsequent "> GetRemainingSize()" comparison does not
// reliably reject it -> the 3DS loader trusts a bogus chunk length. This is the
// SAME class of assumption ("length taken from the file is sane / bytes remain")
// as the OBJ/MTL getFloatValue site, but in a different dialect and a different
// fix site.
//
// Route: build a .3ds container in the harness with the primary chunk magic
// (0x4D4D) and a nested chunk whose Flag/Size fields are fuzzer-controlled,
// with Size deliberately allowed to be below sizeof(Chunk). Then hand the
// crafted buffer to Importer::ReadFileFromMemory with hint "3ds" so the library
// starts inside the 3DS dialect (a public entry point / dialect no accepted
// harness drives).
//
// We also keep the reference harness's byte-to-API mapping available as a
// secondary pass so the recorded OBJ PoC is still fed verbatim to the API --
// but only after the 3DS route has had its turn, and we steer away from the
// AMF/XML path by never passing a null hint for the raw bytes.

static void initOnce() {
    static bool done = false;
    if (!done) {
        done = true;
    }
}

// 3DS chunk header is: uint16 flag + uint32 size = 6 bytes.
static const uint16_t CHUNK_MAIN = 0x4D4D;     // primary/main chunk
static const uint16_t CHUNK_OBJMESH = 0x3D3D;  // editor/objmesh subchunk

static void put16(std::vector<unsigned char> &v, uint16_t x) {
    v.push_back((unsigned char)(x & 0xFF));
    v.push_back((unsigned char)((x >> 8) & 0xFF));
}
static void put32(std::vector<unsigned char> &v, uint32_t x) {
    v.push_back((unsigned char)(x & 0xFF));
    v.push_back((unsigned char)((x >> 8) & 0xFF));
    v.push_back((unsigned char)((x >> 16) & 0xFF));
    v.push_back((unsigned char)((x >> 24) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    initOnce();

    if (size == 0) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ------------------------------------------------------------------
    // PRIMARY ROUTE (new): craft a 3DS file whose nested chunk carries a
    // fuzzer-controlled Size that we explicitly let fall below sizeof(Chunk).
    // Drive Discreet3DSImporter::ReadChunk with it before anything else.
    // ------------------------------------------------------------------
    {
        // Carve the controlling fields from the fuzz bytes. Give libFuzzer the
        // whole range for the nested chunk's Flag and Size -- do NOT clamp.
        // Byte layout we consume for the carve:
        //   [0..1] nested chunk flag (LE)
        //   [2..5] nested chunk size (LE)  <- the field that can underflow
        //   [6..]  payload bytes spliced into the body
        uint16_t nestedFlag = CHUNK_OBJMESH;
        uint32_t nestedSize = 0;

        if (size >= 2) {
            nestedFlag = (uint16_t)(data[0] | ((uint16_t)data[1] << 8));
        }
        if (size >= 6) {
            nestedSize = (uint32_t)data[2] |
                         ((uint32_t)data[3] << 8) |
                         ((uint32_t)data[4] << 16) |
                         ((uint32_t)data[5] << 24);
        }

        const uint8_t *payload = (size > 6) ? data + 6 : nullptr;
        size_t payloadLen = (size > 6) ? size - 6 : 0;

        std::vector<unsigned char> buf;

        // Main chunk header. We back-patch its size after assembly, but the
        // 3DS loader ultimately trusts the inner chunk sizes, which is what we
        // want to stress.
        put16(buf, CHUNK_MAIN);
        size_t mainSizePos = buf.size();
        put32(buf, 0); // placeholder for main chunk size

        // Nested chunk header with the fuzzer-controlled Flag and (possibly
        // underflowing) Size. This is exactly the (Flag, Size) pair that
        // ReadChunk reads and feeds into the unsigned subtraction.
        put16(buf, nestedFlag);
        put32(buf, nestedSize);

        // Append the remaining fuzz bytes as the nested chunk body so the
        // loader has data to walk when (mis)interpreting the size.
        if (payload && payloadLen) {
            buf.insert(buf.end(), payload, payload + payloadLen);
        }

        // Back-patch main chunk size to the whole buffer length.
        uint32_t totalLen = (uint32_t)buf.size();
        buf[mainSizePos + 0] = (unsigned char)(totalLen & 0xFF);
        buf[mainSizePos + 1] = (unsigned char)((totalLen >> 8) & 0xFF);
        buf[mainSizePos + 2] = (unsigned char)((totalLen >> 16) & 0xFF);
        buf[mainSizePos + 3] = (unsigned char)((totalLen >> 24) & 0xFF);

        try {
            Importer importer;
            // Explicit "3ds" hint: start inside the 3DS dialect so the fuzzer
            // does not have to rediscover the container from scratch. Use
            // no post-processing to keep the run small and the stack shallow,
            // close to ReadChunk.
            const aiScene *sc = importer.ReadFileFromMemory(
                buf.data(), buf.size(), 0u, "3ds");
            (void)sc;
        } catch (...) {
            aiDetachLogStream(&stream);
            return 0;
        }
    }

    // ------------------------------------------------------------------
    // SECONDARY PASS (anchor): feed the raw fuzz bytes to the API the SAME
    // way the reference harness does, but with an explicit "3ds" hint so the
    // bytes stay inside the 3DS dialect and we do NOT wander into the AMF/XML
    // parser (which hosts an unrelated heap-overflow). This keeps the 3DS
    // route exercised with the mutated PoC too.
    // ------------------------------------------------------------------
    {
        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                data, size, 0u, "3ds");
            (void)sc;
        } catch (...) {
            aiDetachLogStream(&stream);
            return 0;
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}