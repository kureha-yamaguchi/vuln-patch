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

// Public C API entry points (uncovered route via properties variant)
#include <assimp/cfileio.h>

using namespace Assimp;

// Declared in assimp/cimport.h family; use the properties variant which is an
// uncovered public entry point distinct from Importer::ReadFileFromMemory.
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer, unsigned int pLength, unsigned int pFlags,
    const char *pHint, const aiPropertyStore *props);

// Build an in-memory virtual file set is not available; assimp's MemoryIOSystem
// maps a single buffer to the magic filename and the "mtllib" fallback opens
// the fallback material file name derived from the obj name. Since only one
// buffer exists, the mtllib directive's fallback path reads the SAME buffer as
// the .mtl content. So we craft a single buffer that is simultaneously a valid
// .obj (with an mtllib directive) and, when re-opened as the mtl fallback,
// yields a material body whose last line is a bare 'd'/'di'/'dis' token.
//
// We carve a "displacement marker byte" from the fuzz input to steer which
// truncation (d, di, dis, disp-without-arg) the .mtl tail produces, pushing the
// 'd' switch-case in ObjFileMtlImporter::load to dereference m_DataIt+1..+3
// past m_DataItEnd.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Carve a control byte for which displacement truncation to append.
    // This is given the full range by the fuzzer; we do not clamp to "safe".
    const uint8_t mode = data[0];

    // The remaining bytes are the raw payload. We keep the reference harness's
    // byte-to-API mapping intact by ALSO driving the unmodified (data,size)
    // buffer through the public API below (anchor). But first we construct an
    // exploration buffer that forces the 'd' displacement-check OOB path.

    // --- Exploration buffer: force the 'd' displacement branch at end-of-buffer.
    // The obj parser needs a 'mtllib' directive to trigger material loading.
    // Because the MemoryIOSystem only holds one named buffer, the mtl Open()
    // fails and the fallback opens "<objname-3>mtl". With a single memory file
    // this also fails, so to still hit ObjFileMtlImporter we rely on the
    // fuzzer mutating the payload bytes. The deterministic contribution here is
    // the material-body tail that we feed when the mtl path IS reached: we make
    // the obj body itself contain the mtl-style directive content after the
    // mtllib line, so getNextDataLine yields a line beginning with 'd' that is
    // truncated right after the token.
    //
    // More robustly, we build a buffer that is parsed directly as an .mtl via
    // the ".mtl" hint path is not available; so we keep the hint nullptr (same
    // as reference) and let the obj parser run. The key exploration is the tail
    // shape driven by `mode`.

    std::string tail;
    switch (mode & 0x3) {
        case 0: tail = "d";    break; // bare 'd' at EOF -> *(it+1) OOB
        case 1: tail = "di";   break; // 'di' -> *(it+2),(it+3) OOB
        case 2: tail = "dis";  break; // 'dis' -> *(it+3) OOB
        default: tail = "disp"; break; // 'disp' -> getTexture with no arg
    }

    // Compose an .obj that references a material lib, followed by raw payload,
    // ending with the truncation tail (no trailing newline, no trailing bytes),
    // so the last data line handed to the mtl-style switch ends immediately
    // after the directive token.
    std::vector<char> buf;
    const char *prefix = "mtllib x\nnewmtl m\n";
    buf.insert(buf.end(), prefix, prefix + std::strlen(prefix));

    // Mix in fuzz payload (minus control byte) so mutations explore widely.
    if (size > 1) {
        buf.insert(buf.end(),
                   reinterpret_cast<const char *>(data + 1),
                   reinterpret_cast<const char *>(data + size));
    }

    // Ensure the buffer ends exactly with the truncation tail and nothing else.
    // Put the tail on its own fresh line so the switch sees it as a line start.
    buf.push_back('\n');
    buf.insert(buf.end(), tail.begin(), tail.end());
    // NOTE: intentionally NO trailing newline / NUL after the tail.

    // Drive the exploration buffer through the UNCOVERED public entry point
    // aiImportFileFromMemoryWithProperties (distinct from the accepted
    // harnesses' Importer::ReadFileFromMemory route). Use a property store so a
    // new public API surface (property creation/release) is exercised.
    aiPropertyStore *props = aiCreatePropertyStore();
    const aiScene *sc1 = aiImportFileFromMemoryWithProperties(
        buf.data(),
        static_cast<unsigned int>(buf.size()),
        aiProcessPreset_TargetRealtime_Quality,
        nullptr,
        props);
    if (sc1) {
        aiReleaseImport(sc1);
    }
    aiReleasePropertyStore(props);

    // --- Anchor: preserve the reference harness byte-to-API mapping exactly,
    // feeding the raw (data,size) through the same public memory API form so the
    // recorded PoC remains a valid seed and still reaches the material parser.
    const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(data),
        static_cast<unsigned int>(size),
        aiProcessPreset_TargetRealtime_Quality,
        nullptr,
        nullptr);
    if (sc2) {
        aiReleaseImport(sc2);
    }

    aiDetachLogStream(&stream);
    return 0;
}