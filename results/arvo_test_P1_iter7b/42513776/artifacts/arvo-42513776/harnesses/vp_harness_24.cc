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

// 3DS chunk IDs (from Discreet3DS enum, matching the loader's switch cases)
static const uint16_t CHUNK_MAIN    = 0x4D4D;
static const uint16_t CHUNK_OBJMESH = 0x3D3D;
static const uint16_t CHUNK_OBJBLOCK= 0x4000;

// helper: append little-endian 16/32-bit values
static void put16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
}
static void put32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xFF));
    v.push_back((uint8_t)((x >> 8) & 0xFF));
    v.push_back((uint8_t)((x >> 16) & 0xFF));
    v.push_back((uint8_t)((x >> 24) & 0xFF));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise logging once, mirroring the reference harness setup but
    // only on the first invocation to keep per-input work cheap.
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // ---------------------------------------------------------------
    // ANCHOR: feed the raw (data,size) bytes straight to the public
    // ReadFileFromMemory API, exactly as the reference harness does.
    // We use pFlags = 0 (no post-processing) to avoid the unrelated
    // RemoveRedundantMatsProcess ABRT in the post-process stage, so
    // any crash observed originates in the parsing region itself.
    // A nullptr hint lets the importer sniff the format, so the
    // recorded MD5 PoC still routes into the MD5 parser header scan.
    // ---------------------------------------------------------------
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size, 0, nullptr);
        // importer owns everything; nothing to free.
    }

    // ---------------------------------------------------------------
    // EXPLORE (H8): build a 3DS binary container in-harness that
    // routes into Discreet3DSImporter::ParseObjectChunk's OBJBLOCK
    // name-scan. The loop `while (stream->GetI1()) ++cnt;` trusts a
    // NUL terminator to exist before end-of-data. We carve the chunk
    // sizes from the fuzz bytes (giving libFuzzer the whole range, no
    // clamping to safe values) and splice fuzz bytes into the OBJBLOCK
    // name field so it can run to EOF without a 0 byte.
    // ---------------------------------------------------------------
    if (size >= 4) {
        // Carve controlling fields directly from the fuzz input.
        // These are the chunk Size fields the loader trusts.
        uint32_t objblock_size = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8) |
                                 ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);

        // The payload (name bytes) is the remainder of the fuzz input.
        const uint8_t *name = data;
        size_t name_len = size;

        std::vector<uint8_t> buf;
        buf.reserve(name_len + 32);

        // --- OBJBLOCK inner chunk, built first so we know its length ---
        std::vector<uint8_t> objblock;
        put16(objblock, CHUNK_OBJBLOCK);
        // placeholder size; patch below. ParseObjectChunk reads the name
        // from GetPtr() and scans GetI1() until a 0 byte -- we deliberately
        // supply name bytes with no guaranteed terminator before EOF.
        size_t objblock_size_pos = objblock.size();
        put32(objblock, 0); // patched later
        // Spliced fuzz name bytes (may contain or omit a NUL).
        for (size_t i = 0; i < name_len; ++i) {
            objblock.push_back(name[i]);
        }
        // Patch OBJBLOCK size: use the fuzz-carved value so the length
        // field itself is attacker-controlled (no lower-bound clamp).
        {
            uint32_t sz = objblock_size; // raw fuzz value
            objblock[objblock_size_pos + 0] = (uint8_t)(sz & 0xFF);
            objblock[objblock_size_pos + 1] = (uint8_t)((sz >> 8) & 0xFF);
            objblock[objblock_size_pos + 2] = (uint8_t)((sz >> 16) & 0xFF);
            objblock[objblock_size_pos + 3] = (uint8_t)((sz >> 24) & 0xFF);
        }

        // --- OBJMESH (0x3D3D) wrapping the OBJBLOCK ---
        std::vector<uint8_t> objmesh;
        put16(objmesh, CHUNK_OBJMESH);
        put32(objmesh, (uint32_t)(6 + objblock.size()));
        objmesh.insert(objmesh.end(), objblock.begin(), objblock.end());

        // --- MAIN (0x4D4D) top-level chunk ---
        put16(buf, CHUNK_MAIN);
        put32(buf, (uint32_t)(6 + objmesh.size()));
        buf.insert(buf.end(), objmesh.begin(), objmesh.end());

        Importer importer3ds;
        // Hint "3ds" routes straight into the 3DS binary loader so the
        // fuzzer starts inside the right dialect. pFlags = 0 keeps us out
        // of the post-processing stage.
        importer3ds.ReadFileFromMemory(buf.data(), buf.size(), 0, "3ds");
        // importer owns the scene; nothing to free.
    }

    return 0;
}