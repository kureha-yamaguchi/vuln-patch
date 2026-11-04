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

// 3DS chunk IDs (from code/AssetLib/3DS/3DSHelper.h, values are stable on-disk)
enum {
    CHUNK_MAIN        = 0x4D4D, // MAIN3DS
    CHUNK_OBJMESH     = 0x3D3D, // editor / OBJBLOCK container
    CHUNK_VERSION     = 0x0002,
    CHUNK_MASTER_SCALE= 0x0100,
    CHUNK_AMBCOLOR    = 0x2100,
    CHUNK_MAT_MATERIAL= 0xAFFF,
    CHUNK_RGBF        = 0x0010,
    CHUNK_RGBB        = 0x0011
};

namespace {

// little-endian writers
void w16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
}
void w32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((uint8_t)(v & 0xFF));
    b.push_back((uint8_t)((v >> 8) & 0xFF));
    b.push_back((uint8_t)((v >> 16) & 0xFF));
    b.push_back((uint8_t)((v >> 24) & 0xFF));
}

// A 3DS chunk is: uint16 id, uint32 total_length (incl header), payload...
// We assemble by patching the length after emitting the payload.
struct ChunkWriter {
    std::vector<uint8_t> &buf;
    size_t lenPos;
    size_t startPos;
    ChunkWriter(std::vector<uint8_t> &b, uint16_t id) : buf(b) {
        startPos = buf.size();
        w16(buf, id);
        lenPos = buf.size();
        w32(buf, 0); // placeholder
    }
    void close() {
        uint32_t total = (uint32_t)(buf.size() - startPos);
        buf[lenPos + 0] = (uint8_t)(total & 0xFF);
        buf[lenPos + 1] = (uint8_t)((total >> 8) & 0xFF);
        buf[lenPos + 2] = (uint8_t)((total >> 16) & 0xFF);
        buf[lenPos + 3] = (uint8_t)((total >> 24) & 0xFF);
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
    }

    // ------------------------------------------------------------------
    // ROUTE 1 (new): synthesize a 3DS binary container that drives
    // Discreet3DSImporter::ParseObjectChunk with an adversarial chunk
    // order (AMBCOLOR / MASTER_SCALE before / around MAT_MATERIAL), and
    // feed fuzz-controlled bytes into the color/float fields so the
    // ParseColorChunk / GetF4 paths read attacker data into material/scene
    // state. The fuzzer owns the floats, chunk sub-lengths and the RGB
    // variant selector carved from (data,size).
    // ------------------------------------------------------------------
    {
        // carve a few control bytes from the head of the input; keep the
        // rest as raw payload bytes spliced into the color/float fields.
        const uint8_t sel      = size > 0 ? data[0] : 0;
        const bool    rgbFloat = (sel & 1) != 0;
        const bool    orderMat = (sel & 2) != 0; // material before ambient
        const uint8_t scaleByte= size > 1 ? data[1] : 0;

        // payload bytes we splice into float/color fields come from the tail
        const uint8_t *pay = data;
        size_t paylen = size;

        auto payByte = [&](size_t i) -> uint8_t {
            return paylen ? pay[i % paylen] : 0;
        };

        std::vector<uint8_t> three;
        {
            ChunkWriter main(three, CHUNK_MAIN);
            {
                ChunkWriter ver(three, CHUNK_VERSION);
                w32(three, 3);
                ver.close();
            }
            {
                // editor / object container -> ParseObjectChunk dispatch
                ChunkWriter edit(three, CHUNK_OBJMESH);

                auto emitAmbient = [&]() {
                    ChunkWriter amb(three, CHUNK_AMBCOLOR);
                    if (rgbFloat) {
                        ChunkWriter rgb(three, CHUNK_RGBF);
                        // 3 fuzzed float32s
                        for (int k = 0; k < 12; ++k) three.push_back(payByte(k));
                        rgb.close();
                    } else {
                        ChunkWriter rgb(three, CHUNK_RGBB);
                        three.push_back(payByte(0));
                        three.push_back(payByte(1));
                        three.push_back(payByte(2));
                        rgb.close();
                    }
                    amb.close();
                };

                auto emitMaterial = [&]() {
                    ChunkWriter mat(three, CHUNK_MAT_MATERIAL);
                    // a nested color-chunk inside the material to exercise
                    // ParseMaterialChunk -> ParseColorChunk with fuzz bytes
                    {
                        ChunkWriter rgb(three, rgbFloat ? CHUNK_RGBF : CHUNK_RGBB);
                        if (rgbFloat) {
                            for (int k = 0; k < 12; ++k) three.push_back(payByte(k + 3));
                        } else {
                            three.push_back(payByte(3));
                            three.push_back(payByte(4));
                            three.push_back(payByte(5));
                        }
                        rgb.close();
                    }
                    mat.close();
                };

                if (orderMat) {
                    emitMaterial();
                    emitAmbient();
                } else {
                    emitAmbient();
                    emitMaterial();
                }

                // master scale float, fuzzed
                {
                    ChunkWriter ms(three, CHUNK_MASTER_SCALE);
                    three.push_back(scaleByte);
                    three.push_back(payByte(6));
                    three.push_back(payByte(7));
                    three.push_back(payByte(8));
                    ms.close();
                }

                edit.close();
            }
            main.close();
        }

        Importer importer;
        importer.ReadFileFromMemory(three.data(), three.size(), 0, "3ds");
        // do not inspect / free the returned scene; the importer owns it.
    }

    // ------------------------------------------------------------------
    // ROUTE 2 (anchor): keep the reference harness's exact byte-to-API
    // mapping so the recorded OBJ/MTL PoC still reaches the original
    // getFloatValue crash on the vulnerable build. No re-encoding, no
    // length prefix, raw (data,size), nullptr hint.
    // ------------------------------------------------------------------
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    return 0;
}