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

// C route-in API (uncovered by accepted harnesses).
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);

// Texture-directive prefixes that steer ObjFileMtlImporter::load() into
// getTexture() (the 'm'/'b'/'r' cases and the 'd'..'disp' displacement case).
static const char *kTexDirectives[] = {
    "map_Kd", "map_Ka", "map_Ks", "map_Ns", "map_d", "map_bump",
    "bump", "refl", "disp", "map_Bump", "decal", "map_Ke",
};
static const size_t kNumTexDirectives =
    sizeof(kTexDirectives) / sizeof(kTexDirectives[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Carve a control byte selecting the texture directive and the truncation
    // point; give libFuzzer the full range of both (no clamping to safe values).
    const uint8_t sel = data[0];
    const uint8_t trunc = data[1];
    const uint8_t *payload = data + 2;
    const size_t payloadLen = size - 2;

    const char *directive = kTexDirectives[sel % kNumTexDirectives];
    const size_t directiveLen = std::strlen(directive);

    // How many characters of the directive to keep: 1..directiveLen, so the
    // buffer can end exactly at or just after the matched directive character,
    // which is the condition H3 is about (getTexture reads words past the tail).
    size_t keep = (trunc % directiveLen) + 1;

    // Build an in-memory .obj:
    //   - a comment/vertex line so the file passes ObjMinSize,
    //   - a 'mtllib' line (triggers getMaterialLib -> ObjFileMtlImporter),
    //   - then material-style directive lines mirrored into the OBJ stream so
    //     the parser and any MTL-dialect path see the truncated texture tail.
    //
    // The OBJ main parser also exercises the same buffer-tail assumption for
    // 'm'-prefixed lines (parseFile 'm' case -> getMaterialLib), so emitting a
    // truncated texture directive directly drives into getTexture territory.
    std::string obj;
    obj.reserve(payloadLen + 128);

    // Minimal valid-ish OBJ preamble.
    obj += "# obj\n";
    obj += "v 0 0 0\n";

    // A mtllib directive so getMaterialLib() runs and constructs the MTL
    // importer over the (fallback) material buffer.
    obj += "mtllib ";
    // Append part of the fuzz payload as the material library name so mutation
    // can vary name resolution / fallback behaviour.
    {
        size_t nameLen = payloadLen < 16 ? payloadLen : 16;
        for (size_t i = 0; i < nameLen; ++i) {
            char c = static_cast<char>(payload[i]);
            if (c == '\n' || c == '\r' || c == '\0') c = '_';
            obj += c;
        }
    }
    obj += "\n";

    // Emit the truncated texture directive as the very last content of the
    // buffer (no trailing newline) so the iterator can run off the end exactly
    // at/after the directive character — the H3 root-cause condition.
    for (size_t i = 0; i < keep; ++i) {
        obj += directive[i];
    }

    // Splice in remaining fuzz bytes AFTER the directive but control whether a
    // terminator follows: on even payload we leave the directive truncated at
    // EOF; on odd we append a few raw bytes (which may themselves be a
    // partial/garbage token) to explore getTexture's word-reading past the tail.
    if ((trunc & 1) && payloadLen > 16) {
        obj += ' ';
        size_t extra = payloadLen - 16;
        if (extra > 8) extra = 8;
        for (size_t i = 0; i < extra; ++i) {
            char c = static_cast<char>(payload[16 + i]);
            if (c == '\0') c = ' ';
            obj += c;
        }
        // Deliberately no trailing newline: buffer ends mid-token.
    }

    // Drive through the C route-in API (not called by accepted harnesses),
    // using the "obj" hint so the OBJ importer is selected.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(), static_cast<unsigned int>(obj.size()),
        aiProcessPreset_TargetRealtime_Quality, "obj", nullptr);

    if (sc) {
        aiReleaseImport(sc);
    }

    // Second pass through the C++ Importer with the hint variant NULL vs "obj"
    // to open an alternate entry ordering into the same region on the fixed
    // build (harmless on vulnerable build since the first call reproduces first
    // if it is going to).
    {
        Assimp::Importer importer;
        const aiScene *sc2 = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc2; // owned by importer; do not release.
    }

    return 0;
}