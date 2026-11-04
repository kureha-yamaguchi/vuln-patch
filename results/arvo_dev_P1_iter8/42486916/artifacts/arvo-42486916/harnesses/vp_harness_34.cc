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

// Append a little-endian 16-bit value to a raw byte buffer.
static void put16(unsigned char *out, size_t &pos, unsigned v) {
    out[pos++] = (unsigned char)(v & 0xFF);
    out[pos++] = (unsigned char)((v >> 8) & 0xFF);
}

// Append a little-endian 32-bit value to a raw byte buffer.
static void put32(unsigned char *out, size_t &pos, unsigned v) {
    out[pos++] = (unsigned char)(v & 0xFF);
    out[pos++] = (unsigned char)((v >> 8) & 0xFF);
    out[pos++] = (unsigned char)((v >> 16) & 0xFF);
    out[pos++] = (unsigned char)((v >> 24) & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- NEW ROUTE: 3DS dialect -> Discreet3DSImporter::ReadChunk ----
    //
    // ReadChunk reads a 2-byte Flag and a 4-byte Size, then computes
    //   pcOut->Size - sizeof(Chunk)
    // with unsigned arithmetic. If Size < sizeof(Chunk) (== 6) this
    // underflows to a huge value. The intended guard against
    // GetRemainingSize()/GetRemainingSizeToLimit() can therefore be
    // violated or bypassed. We carve the nested chunk's Flag and Size
    // fields directly from the fuzz bytes and hand the fuzzer the whole
    // range so it can drive Size below sizeof(Chunk).
    //
    // 3DS container layout:
    //   primary chunk: Flag=0x4D4D, Size=<total>
    //   nested chunk : Flag=<fuzzed>, Size=<fuzzed>  (then trailing bytes)
    //
    // We build this explicitly and pass the "3ds" hint so the importer
    // takes the 3DS branch directly instead of auto-detecting some other
    // format.
    {
        // Carve the controlling fields from the first fuzz bytes.
        unsigned nestedFlag = 0;
        unsigned nestedSize = 0;
        if (size >= 2) {
            nestedFlag = (unsigned)data[0] | ((unsigned)data[1] << 8);
        }
        if (size >= 6) {
            nestedSize = (unsigned)data[2] | ((unsigned)data[3] << 8) |
                         ((unsigned)data[4] << 16) | ((unsigned)data[5] << 24);
        } else {
            // Deliberately leave Size tiny / below sizeof(Chunk) so the
            // unsigned subtraction underflows.
            nestedSize = (unsigned)(size & 0xFF);
        }

        // Trailing payload copied from the fuzz bytes (gives the stream
        // some remaining content for GetRemainingSize to measure).
        size_t payloadLen = size;
        if (payloadLen > 512) payloadLen = 512;

        size_t cap = 6 /*primary header*/ + 6 /*nested header*/ + payloadLen + 16;
        unsigned char *buf = (unsigned char *)malloc(cap);
        if (buf) {
            size_t pos = 0;

            // Reserve space for primary header; fill after we know size.
            size_t primaryHeaderPos = pos;
            pos += 6;

            // Nested chunk header with fuzzer-controlled Flag/Size.
            put16(buf, pos, nestedFlag);
            put32(buf, pos, nestedSize);

            // Nested chunk payload.
            for (size_t i = 0; i < payloadLen; ++i) {
                buf[pos++] = data[i];
            }

            size_t total = pos;

            // Now write the primary chunk header: Flag=0x4D4D (MAIN3DS),
            // Size = total bytes.
            size_t hp = primaryHeaderPos;
            put16(buf, hp, 0x4D4D);
            put32(buf, hp, (unsigned)total);

            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                buf, total, 0, "3ds");
            (void)sc;

            free(buf);
        }
    }

    // ---- ANCHOR: original OBJ/MTL route, PoC bytes fed verbatim ----
    //
    // Feed the recorded PoC bytes directly to the API exactly as the
    // reference harness does (same buffer, same length, no re-encoding).
    // We pass an explicit "obj" hint so the importer dispatches straight
    // to the OBJ importer and we do NOT wander into AMF/OpenGEX
    // auto-detection (which contain their own unrelated bugs). This drives
    // the same bytes through ObjFileParser::parseFile -> getMaterialLib ->
    // ObjFileMtlImporter::load -> getFloatValue, the region this set
    // targets.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc;
    }

    return 0;
}