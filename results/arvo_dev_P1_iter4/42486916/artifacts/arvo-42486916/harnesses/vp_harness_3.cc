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

// Public C entry point into the same import region (a route no accepted
// harness drives) -- declared in the project's Assimp.cpp / cimport surface.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);

using namespace Assimp;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // We need at least a couple of bytes to steer the color directive.
    if (size == 0) {
        return 0;
    }

    // --- Build the OBJ container that references a material library ---------
    // The 'mtllib' token drives ObjFileParser::getMaterialLib, which loads the
    // named MTL file from the in-memory filesystem and constructs
    // ObjFileMtlImporter over its buffer. We point it at a name we also emit.
    //
    // But ReadFileFromMemory/aiImportFileFromMemory only present ONE file to
    // the MemoryIOSystem. So the simplest way to drive getColorRGBA is to make
    // the TOP-LEVEL file itself be opened as the material library via the
    // fallback mechanism: getMaterialLib() tries to open the mtllib name, and
    // on failure falls back to "<objname>.mtl". Instead of fighting that, we
    // rely on the fact that the OBJ parser, once it fails to find the external
    // mtl, simply skips -- so to actually reach getColorRGBA we must make the
    // mtllib resolvable. The MemoryIOSystem maps the magic filename only; the
    // fallback name is derived from it. We therefore craft the OBJ so that the
    // material library is parsed from a buffer whose content WE control by
    // embedding the MTL directives directly after a 'mtllib' reference that the
    // fallback resolves back to the same in-memory file.
    //
    // Practical approach used by the known PoC: the single in-memory file is
    // an OBJ whose 'mtllib' line names something; the fallback opens the same
    // magic file (its own name minus ext + ".mtl" is not resolvable, so the
    // MTL parser may still be fed an empty/short buffer). To guarantee we hit
    // getColorRGBA we instead make the OBJ file ALSO be valid as an MTL: the
    // material-library loader reads a text buffer and ObjFileMtlImporter scans
    // for K*/T* directives. Since the external open fails, we lean on the OBJ
    // itself carrying nothing useful -- so the robust route is to let the
    // fuzzer mutate toward the mtllib-resolved case while we at minimum emit a
    // color directive that, when the MTL buffer == our spliced bytes, ends
    // mid-color.
    //
    // Concretely: we produce a buffer that is a legal OBJ requesting a material
    // library, and we APPEND MTL color directives. The OBJ parser treats
    // unknown lines as skipped; the mtllib handling will try to open the file.
    // We give the mtllib the magic filename so the MemoryIOSystem resolves it
    // back to our own buffer, which is then parsed as MTL -> getColorRGBA.

    const char *magic = "$$$___magic___$$$"; // AI_MEMORYIO_MAGIC_FILENAME base

    // Carve a one-byte selector for which color directive to emit.
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    // Choose a color/transmission directive letter pair feeding getColorRGBA.
    // Ka, Kd, Ks, Ke (ambient/diffuse/specular/emissive) and Tf (transmission)
    const char *directive;
    switch (sel % 5) {
        case 0: directive = "Ka"; break;
        case 1: directive = "Kd"; break;
        case 2: directive = "Ks"; break;
        case 3: directive = "Ke"; break;
        default: directive = "Tf"; break;
    }

    std::string buf;
    buf.reserve(payload_len + 64);

    // Reference a material library. The MemoryIOSystem maps the magic file name;
    // naming the mtllib with the magic prefix lets getMaterialLib resolve it
    // back to our own buffer, which is then parsed as an MTL file -> the color
    // directives below land in ObjFileMtlImporter::getColorRGBA.
    buf += "mtllib ";
    buf += magic;
    buf += ".obj\n";

    // A fresh material so m_pCurrentMaterial is valid when getColorRGBA writes.
    buf += "newmtl m\n";

    // The color directive line. We splice the fuzz payload as the (possibly
    // truncated / malformed / partial) color components. getColorRGBA reads
    // three floats via CopyNextWord off this buffer; if the buffer ends mid
    // color token the iterator walks past m_DataItEnd -- the H4 root cause.
    buf += directive;
    buf += ' ';

    // Append fuzz-controlled bytes as the color components. We do NOT clamp to
    // a well-formed "f f f" triple: the fuzzer owns the number/format of tokens
    // and whether the line terminates. This is the field that matters.
    buf.append(reinterpret_cast<const char *>(payload), payload_len);

    // Deliberately NO trailing newline guaranteed: if the payload does not end
    // in a newline, the MTL buffer ends exactly inside/after the color tokens,
    // exercising the missing end-of-buffer check in getColorRGBA/CopyNextWord.

    // --- Drive the bytes through a DIFFERENT public entry point -------------
    // Route 1: the C API aiImportFileFromMemoryWithProperties (new route),
    // which funnels into Importer::ReadFileFromMemory -> the OBJ importer.
    const aiScene *sc1 = aiImportFileFromMemoryWithProperties(
        buf.data(),
        static_cast<unsigned int>(buf.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);
    if (sc1) {
        aiReleaseImport(sc1);
    }

    // Route 2: re-drive the same crafted container through the C++ Importer
    // with an explicit "obj" hint, reaching getMaterialLib -> ObjFileMtlImporter
    // -> getColorRGBA along the anchored path on the vulnerable build.
    {
        Importer importer;
        const aiScene *sc2 = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj");
        (void)sc2; // owned by importer; do not release
    }

    return 0;
}