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

// Route H7: drive bytes into the 3DS binary loader via the "3ds" hint.
// Discreet3DSImporter::ReadChunk computes `Size - sizeof(Chunk)` with Size
// read straight from the file; a Size < sizeof(Chunk) underflows the
// unsigned subtraction. We build a minimal 3DS container whose primary
// chunk (0x4D4D) Size field is carved directly from the fuzz bytes, giving
// libFuzzer the whole range of that controlling field.
//
// The main (data,size) buffer is still passed to ReadFileFromMemory exactly
// as the reference harness does, so the recorded MD5 PoC remains a valid seed
// for the first (anchor) call below.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // --- ANCHOR: exact reference byte-to-API mapping (keeps PoC valid) ---
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality,
                                    nullptr);
    }

    // --- EXPLORE: new route into Discreet3DSImporter::ReadChunk via "3ds" ---
    // Build a 3DS container in the harness so the fuzzer starts inside the
    // binary dialect. 3DS chunk header = 2-byte Flag (little endian) +
    // 4-byte Size (little endian), i.e. sizeof(Chunk) == 6.
    //
    // We carve the primary chunk's Size field from the first 4 fuzz bytes
    // and let the rest of the fuzz bytes become the chunk payload. Giving
    // the fuzzer the whole 32-bit Size range exercises the unchecked
    // `Size - sizeof(Chunk)` subtraction (underflow when Size < 6).
    {
        std::vector<uint8_t> buf;
        buf.reserve(size + 16);

        // Primary chunk flag: CHUNK_MAIN = 0x4D4D
        buf.push_back(0x4D);
        buf.push_back(0x4D);

        // Size field (4 bytes LE) carved from fuzz input; default to a tiny
        // value that underflows the Size - sizeof(Chunk) computation.
        uint32_t primarySize = 0;
        if (size >= 4) {
            primarySize = (uint32_t)data[0] |
                          ((uint32_t)data[1] << 8) |
                          ((uint32_t)data[2] << 16) |
                          ((uint32_t)data[3] << 24);
        } else {
            primarySize = 2; // < sizeof(Chunk)==6 -> unsigned underflow
        }
        buf.push_back((uint8_t)(primarySize & 0xFF));
        buf.push_back((uint8_t)((primarySize >> 8) & 0xFF));
        buf.push_back((uint8_t)((primarySize >> 16) & 0xFF));
        buf.push_back((uint8_t)((primarySize >> 24) & 0xFF));

        // Remaining fuzz bytes become the chunk body (subchunks etc.).
        // These let mutations drive ParseMainChunk/ReadChunk recursion where
        // nested Size fields are likewise trusted.
        if (size > 4) {
            buf.insert(buf.end(), data + 4, data + size);
        }

        Importer importer;
        importer.ReadFileFromMemory(buf.data(), buf.size(),
                                    aiProcessPreset_TargetRealtime_Quality,
                                    "3ds");
    }

    aiDetachLogStream(&stream);
    return 0;
}