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

// H8: Discreet3DSImporter::ParseObjectChunk
//
// Route: ReadFileFromMemory(data,size,...,"3ds") -> 3DS loader ->
//        ReadChunk/ParseChunk -> ParseObjectChunk, where the OBJBLOCK /
//        BIT_MAP cases do `while (stream->GetI1()) ++cnt;` over a raw
//        stream, trusting a NUL terminator exists before end-of-data.
//
// We build a minimal but structurally-valid 3DS container in the harness so
// the sniffer routes to the 3DS importer (hint "3ds"), with the OBJBLOCK
// name string running to EOF without a terminating 0 byte. The fuzzer owns
// the name bytes (spliced from the fuzz input) and the chunk-size fields are
// taken straight from the input so libFuzzer can drive the trusted length
// fields into the unbounded-scan state.

// 3DS chunk ids we need
static const uint16_t CHUNK_MAIN     = 0x4D4D;
static const uint16_t CHUNK_OBJMESH  = 0x3D3D; // EDIT3DS / object mesh
static const uint16_t CHUNK_OBJBLOCK = 0x4000; // named object -> ParseObjectChunk

static void put16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
}
static void put32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time library init parity with the reference harness.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // Need at least a few control bytes plus a payload.
    if (size < 8) {
        return 0;
    }

    // Carve two file-controlled size fields explicitly from the first bytes.
    // These feed into the 3DS chunk-size logic (trusted length fields) so the
    // fuzzer can drive them into underflow / mismatch states too. We do NOT
    // clamp them to the "correct" value on purpose.
    uint32_t objblockSizeField =
        (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
        ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
    (void)objblockSizeField; // used below as a field value, varied by fuzzer

    uint16_t fuzzChunkId =
        (uint16_t)data[4] | ((uint16_t)data[5] << 8);
    (void)fuzzChunkId;

    // The remainder of the input is the object name payload that runs to EOF
    // without a guaranteed terminating 0 byte.
    const uint8_t *name = data + 6;
    size_t nameLen = size - 6;

    // Build a 3DS container:
    //   MAIN (4D4D)
    //     OBJMESH (3D3D)
    //       OBJBLOCK (4000) [ name string ... EOF, no NUL ]
    //
    // Chunk header is 6 bytes: uint16 id + uint32 size (size includes header).
    //
    // We deliberately place the OBJBLOCK name so it reaches end-of-buffer. The
    // library's ParseObjectChunk will scan GetI1() looking for a 0 terminator;
    // if the fuzzed name bytes contain no 0, the scan is driven to the buffer
    // boundary — the sibling of the MD5 unbounded-scan root cause.

    const size_t HDR = 6;

    // Inner OBJBLOCK body is just the (possibly unterminated) name bytes.
    size_t objblockBody = nameLen;
    size_t objblockTotal = HDR + objblockBody;

    size_t objmeshBody = objblockTotal;
    size_t objmeshTotal = HDR + objmeshBody;

    size_t mainBody = objmeshTotal;
    size_t mainTotal = HDR + mainBody;

    // Guard against absurd sizes.
    if (mainTotal > (size_t)(64 * 1024 * 1024)) {
        return 0;
    }

    unsigned char *buf = (unsigned char *)malloc(mainTotal);
    if (!buf) {
        return 0;
    }

    size_t off = 0;

    // MAIN chunk header
    put16(buf + off, CHUNK_MAIN);
    put32(buf + off + 2, (uint32_t)mainTotal);
    off += HDR;

    // OBJMESH chunk header
    put16(buf + off, CHUNK_OBJMESH);
    put32(buf + off + 2, (uint32_t)objmeshTotal);
    off += HDR;

    // OBJBLOCK chunk header. For the real (well-formed) nesting its size field
    // should be objblockTotal; we intentionally feed a fuzzer-controlled value
    // here so the trusted length field is exercised across its whole range,
    // but fall back to the structurally-consistent value for the low bytes so
    // the sniffer still accepts the container often enough to reach the scan.
    {
        uint32_t sizeField = (uint32_t)objblockTotal;
        // Mix in a fuzzer-chosen bit so the length field is not always perfect.
        if (data[6 % size] & 0x01) {
            sizeField = objblockSizeField;
        }
        put16(buf + off, CHUNK_OBJBLOCK);
        put32(buf + off + 2, sizeField);
        off += HDR;
    }

    // OBJBLOCK name body: fuzzer-owned bytes, running to EOF with no forced 0.
    if (objblockBody) {
        memcpy(buf + off, name, objblockBody);
        off += objblockBody;
    }

    // Drive the real public API with hint "3ds" so format sniffing routes to
    // the 3DS importer (keeping us out of OpenGEX/ODDL and MD5 post-process
    // stages). Use a light post-process preset to avoid unrelated
    // post-processing assertion paths.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf, mainTotal,
            aiProcess_ValidateDataStructure, // minimal, avoid heavy stages
            "3ds");
        (void)sc;
    }

    free(buf);
    return 0;
}