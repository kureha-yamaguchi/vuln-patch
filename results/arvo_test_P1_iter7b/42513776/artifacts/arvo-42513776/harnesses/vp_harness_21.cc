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

// H7: Discreet3DSImporter::ReadChunk
//
// Root cause sibling: ReadChunk trusts a file-supplied Size field and computes
// `Size - sizeof(Chunk)` which underflows to a huge unsigned value when Size is
// smaller than sizeof(Chunk) (==6). The two bounds checks then compare that
// enormous value against GetRemainingSize()/GetRemainingSizeToLimit(), which can
// be bypassed, so parsing proceeds trusting a length field never lower-bounded.
// This is the same "length/terminator from file trusted without a lower-bound
// check" assumption as the MD5 header unbounded scan.
//
// ANCHOR: The recorded PoC must still reach the MD5 parser the same way the
// reference harness feeds it. The reference harness calls:
//     importer.ReadFileFromMemory(data, size, <flags>, nullptr);
// with the PoC bytes verbatim. We keep an exact-mapping anchor call for the PoC,
// but:
//   * use pHint="3ds" so the FUZZER's mutations drive the 3DS ReadChunk route;
//   * use flag 0 (no post-processing) to avoid the unrelated RemoveRedundantMats
//     / OBJ / OpenDDL post/auto-detect crashes that are not our root cause.
//
// We carve the controlling Size field explicitly from the fuzz bytes so the
// fuzzer owns the full value range (including Size < sizeof(Chunk)).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // ---- EXPLORATION ROUTE (H7): build a .3ds container around fuzz bytes ----
    //
    // 3DS primary chunk layout (little-endian):
    //   uint16 Flag  (primary == 0x4D4D)
    //   uint32 Size  (total chunk size incl. the 6-byte header)
    //   ... chunk body ...
    //
    // We emit the fixed primary magic 0x4D4D and splice a fuzzer-controlled Size
    // (lower-bound unconstrained, so it can be < 6 and trigger the unsigned
    // underflow in ReadChunk) followed by the remaining fuzz bytes as body.
    {
        // Carve a 32-bit Size from the first bytes of the input (fuzzer owns it).
        uint32_t chunkSize = 0;
        for (size_t i = 0; i < 4 && i < size; ++i) {
            chunkSize |= (uint32_t)data[i] << (8 * i);
        }

        // Body = whatever fuzz bytes remain after the 4 size-carving bytes.
        const uint8_t *body = (size > 4) ? data + 4 : data;
        size_t bodyLen = (size > 4) ? size - 4 : 0;

        std::string buf;
        buf.reserve(6 + bodyLen);
        // Flag = 0x4D4D (primary chunk)
        buf.push_back((char)0x4D);
        buf.push_back((char)0x4D);
        // Size (little-endian, UNCLAMPED - may be < 6 to drive the underflow)
        buf.push_back((char)(chunkSize & 0xFF));
        buf.push_back((char)((chunkSize >> 8) & 0xFF));
        buf.push_back((char)((chunkSize >> 16) & 0xFF));
        buf.push_back((char)((chunkSize >> 24) & 0xFF));
        // Chunk body
        buf.append(reinterpret_cast<const char *>(body), bodyLen);

        Importer importer3ds;
        // No post-processing (flags=0): keep execution inside the 3DS parser so
        // crashes come from the region's unchecked assumption, not post-process.
        importer3ds.ReadFileFromMemory(buf.data(), buf.size(), 0, "3ds");
    }

    // ---- ANCHOR: feed the PoC bytes verbatim to the MD5 route -----------------
    //
    // The recorded PoC starts with "MD5Version 10..." and crashes the MD5 header
    // scan. We feed (data,size) unchanged with the md5mesh hint so the seeded PoC
    // reaches ParseHeader/SkipSpacesAndLineEnd exactly as it does in the
    // reference harness. Using the explicit hint avoids generic auto-detection
    // routing the PoC into unrelated OBJ/OpenGEX parsers.
    {
        Importer importerMd5;
        importerMd5.ReadFileFromMemory(data, size, 0, "md5mesh");
    }

    return 0;
}