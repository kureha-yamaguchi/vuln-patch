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

// Sibling-bug harness for the ObjFileMtlImporter::getFloatValue SEGV.
//
// Root cause: the OBJ / MTL parsers advance an iterator (m_DataIt) past tokens
// like 'd', 'N', 'n' and then dereference / copy the "next word" WITHOUT
// re-checking m_DataIt against m_DataItEnd. When the material buffer ends
// immediately after such a directive, CopyNextWord / fast_atof walk off the
// end of the std::vector<char> backing store -> out-of-bounds read / SEGV.
//
// The reference harness drives ReadFileFromMemory generically. To actually
// reach the material (.mtl) parser, the OBJ stream must contain a "mtllib"
// directive whose referenced file can be opened. The PoC does exactly this
// by naming an in-memory sibling file. We keep the SAME bytes->API mapping
// for the anchor (the whole buffer is handed to the importer as the "file"),
// and additionally EXPLORE sibling material directives that funnel into the
// very same getFloatValue / getColorRGBA / getTexture off-by-end logic.
//
// Exploration strategy:
//   - mode byte selects whether we feed the raw fuzz bytes straight through
//     (anchor: preserves the PoC), or whether we synthesize an OBJ wrapper
//     that drives a variety of MTL directives whose payload is the fuzzed
//     remainder. All of these converge on the same truncated-token bug class.

static const aiScene *run(const std::vector<char> &buf) {
    Importer importer;
    // Hint "obj" forces the OBJ importer to claim the memory file, which is
    // what routes execution through ObjFileParser -> getMaterialLib ->
    // ObjFileMtlImporter -> getFloatValue, the under-fuzzed region.
    return importer.ReadFileFromMemory(
        buf.empty() ? "" : buf.data(), buf.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    if (size == 0) {
        aiDetachLogStream(&stream);
        return 0;
    }

    // First byte selects the exploration mode; remainder is the payload.
    const uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    const size_t plen = size - 1;

    // ---- Anchor run: feed the raw input unchanged (preserves the PoC). ----
    {
        std::vector<char> raw(data, data + size);
        const aiScene *sc = run(raw);
        (void)sc;
    }

    // ---- Exploration run: synthesize a truncated-material stress case. ----
    // We build an OBJ that forces the MTL parser to encounter a chosen
    // directive immediately followed by end-of-buffer or a truncated word,
    // which is precisely the condition the crash frames fail to guard.
    switch (mode % 8) {
        case 0: {
            // 'd ' alpha value then EOF -> getFloatValue on empty tail.
            std::string obj = "d";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
        case 1: {
            // 'Ns' specular exponent truncated.
            std::string obj = "Ns";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
        case 2: {
            // 'Ni' index of refraction truncated.
            std::string obj = "Ni";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
        case 3: {
            // 'Ka'/'Kd'/'Ks'/'Ke' color directive truncated -> getColorRGBA.
            std::string obj = "Ka";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
        case 4: {
            // 'Tf' transmission color truncated.
            std::string obj = "Tf";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
        case 5: {
            // 'map_Kd'/'bump'/'refl' texture directive truncated -> getTexture.
            std::string obj = "map_";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
        case 6: {
            // Full OBJ wrapper pointing at an inline-ish mtllib token, then
            // fuzzed material body. This exercises the getMaterialLib ->
            // ObjFileMtlImporter construction path with fuzzed content.
            std::string obj;
            obj += "mtllib ";
            // Use a short material name then newline then fuzzed material body;
            // even if the lib file can't be opened, the OBJ parser path itself
            // is exercised with varied truncation.
            obj += "m\n";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
        default: {
            // 'illum' / 'newmtl' plus truncated tail to reach createMaterial /
            // getIlluminationModel sibling branches.
            std::string obj = "newmtl ";
            obj.append(reinterpret_cast<const char *>(payload), plen);
            obj += "\nillum ";
            std::vector<char> buf(obj.begin(), obj.end());
            const aiScene *sc = run(buf);
            (void)sc;
            break;
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}