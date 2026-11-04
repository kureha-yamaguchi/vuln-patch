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

// Helper: little-endian 16-bit chunk-id / 32-bit size writer for a 3DS chunk.
static void putU16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
}
static void putU32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((uint8_t)(x & 0xff));
    v.push_back((uint8_t)((x >> 8) & 0xff));
    v.push_back((uint8_t)((x >> 16) & 0xff));
    v.push_back((uint8_t)((x >> 24) & 0xff));
}

// 3DS chunk IDs (from Discreet3DS enum, well-known constants).
enum {
    CHUNK_MAIN3DS   = 0x4D4D,
    CHUNK_OBJMESH   = 0x3D3D, // editor / edit chunk
    CHUNK_AMBCOLOR  = 0x2100,
    CHUNK_MAT_MATERIAL = 0xAFFF,
    CHUNK_MASTER_SCALE = 0x0100,
    CHUNK_RGBF      = 0x0010,
    CHUNK_RGBB      = 0x0011
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
        // Nothing special to init; Importer handles its own setup.
    }

    // ---------------------------------------------------------------
    // ROUTE: Discreet3DSImporter::ParseObjectChunk  (sibling H7)
    //
    // We build a MAIN3DS 3DS container in the harness and splice the
    // fuzz bytes directly into the float/color payload fields and the
    // chunk flags/sizes, so the fuzzer starts inside the 3DS dialect.
    // The adversarial ordering (AMBCOLOR / MASTER_SCALE before any
    // MAT_MATERIAL) lets ParseColorChunk / GetF4 read material-adjacent
    // state before a material context is established.
    //
    // We pass the explicit "3ds" hint so the input is routed ONLY to
    // the 3DS loader, keeping us away from the AMF/irrXML path and any
    // generic format sniffing that produced unrelated crashes.
    // ---------------------------------------------------------------

    if (size < 8) {
        return 0;
    }

    // Carve some controlling bytes. The fuzzer owns these directly.
    // b0 selects which inner chunk ordering / which color encoding.
    const uint8_t sel = data[0];

    // Remaining payload: this is what we splice into the chunk value
    // fields (color floats, master scale float, material chunk body).
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the color body: either an RGBF (3 floats) or RGBB (3 bytes)
    // sub-chunk, fed from the fuzz payload with NO clamping.
    std::vector<uint8_t> colorBody;
    {
        std::vector<uint8_t> sub;
        if (sel & 1) {
            // RGBF: 3 * 4 bytes of float, carved from payload.
            uint8_t f[12];
            for (int i = 0; i < 12; ++i) {
                f[i] = (i < (int)payloadLen) ? payload[i] : (uint8_t)0;
            }
            putU16(sub, CHUNK_RGBF);
            putU32(sub, 6 + 12);
            for (int i = 0; i < 12; ++i) sub.push_back(f[i]);
        } else {
            // RGBB: 3 bytes carved from payload.
            uint8_t rgb[3];
            for (int i = 0; i < 3; ++i) {
                rgb[i] = (i < (int)payloadLen) ? payload[i] : (uint8_t)0;
            }
            putU16(sub, CHUNK_RGBB);
            putU32(sub, 6 + 3);
            sub.push_back(rgb[0]);
            sub.push_back(rgb[1]);
            sub.push_back(rgb[2]);
        }
        colorBody = sub;
    }

    // AMBCOLOR chunk wrapping the color body.
    std::vector<uint8_t> ambChunk;
    putU16(ambChunk, CHUNK_AMBCOLOR);
    putU32(ambChunk, (uint32_t)(6 + colorBody.size()));
    ambChunk.insert(ambChunk.end(), colorBody.begin(), colorBody.end());

    // MASTER_SCALE chunk: a single float (GetF4) carved from payload.
    std::vector<uint8_t> masterScale;
    {
        uint8_t f[4];
        for (int i = 0; i < 4; ++i) {
            size_t idx = 12 + i; // after the color floats region
            f[i] = (idx < payloadLen) ? payload[idx] : (uint8_t)0;
        }
        putU16(masterScale, CHUNK_MASTER_SCALE);
        putU32(masterScale, 6 + 4);
        for (int i = 0; i < 4; ++i) masterScale.push_back(f[i]);
    }

    // MAT_MATERIAL chunk placed AFTER the color/scale chunks (adversarial
    // ordering). Its body is drawn straight from the fuzz payload so the
    // material-chunk parser sees arbitrary sub-chunk flags and sizes.
    std::vector<uint8_t> matChunk;
    {
        std::vector<uint8_t> body;
        // Give the material chunk the tail of the payload (if any) so the
        // fuzzer owns the sub-chunk flags/sizes inside it.
        size_t off = 16;
        for (size_t i = off; i < payloadLen; ++i) {
            body.push_back(payload[i]);
        }
        putU16(matChunk, CHUNK_MAT_MATERIAL);
        putU32(matChunk, (uint32_t)(6 + body.size()));
        matChunk.insert(matChunk.end(), body.begin(), body.end());
    }

    // The edit/object chunk (0x3D3D) contains, in order:
    //   AMBCOLOR, MASTER_SCALE, MAT_MATERIAL
    std::vector<uint8_t> editBody;
    editBody.insert(editBody.end(), ambChunk.begin(), ambChunk.end());
    editBody.insert(editBody.end(), masterScale.begin(), masterScale.end());
    editBody.insert(editBody.end(), matChunk.begin(), matChunk.end());

    std::vector<uint8_t> editChunk;
    putU16(editChunk, CHUNK_OBJMESH);
    putU32(editChunk, (uint32_t)(6 + editBody.size()));
    editChunk.insert(editChunk.end(), editBody.begin(), editBody.end());

    // MAIN3DS container wrapping the edit chunk.
    std::vector<uint8_t> file3ds;
    putU16(file3ds, CHUNK_MAIN3DS);
    putU32(file3ds, (uint32_t)(6 + editChunk.size()));
    file3ds.insert(file3ds.end(), editChunk.begin(), editChunk.end());

    // Drive the real public API through the 3DS loader explicitly.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            file3ds.data(), file3ds.size(),
            aiProcessPreset_TargetRealtime_Quality, "3ds");
        (void)sc;
    }

    // ---------------------------------------------------------------
    // ANCHOR: keep the original PoC's byte-to-API mapping intact so the
    // recorded OBJ/MTL self-reference crash still fires on the vulnerable
    // build. We feed the raw (data,size) with the "obj" hint, which keeps
    // the input constrained to the OBJ parser path that reaches
    // ObjFileMtlImporter::load -> getFloatValue, while avoiding the
    // unrelated AMF/irrXML sniffing route.
    // ---------------------------------------------------------------
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size,
            aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc;
    }

    return 0;
}