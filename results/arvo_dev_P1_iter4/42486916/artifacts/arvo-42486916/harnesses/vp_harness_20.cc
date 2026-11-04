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

// Route in through the public C API aiImportFileFromMemory (cimport.h),
// which no accepted harness calls. The reference harness uses the C++
// Importer::ReadFileFromMemory; aiImportFileFromMemoryWithProperties is
// already covered, but the plain aiImportFileFromMemory C entry point is
// a distinct public route into BaseImporter::ReadFile -> ObjFileImporter.
//
// H4 target: ObjFileMtlImporter::getColorRGBA, reached when an OBJ
// 'mtllib' resolves to an MTL buffer whose color directive (Kd/Ka/Ks/Ke/Tf)
// ends mid-component, so CopyNextWord walks past m_DataItEnd.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // --- Pass 1: feed the fuzz bytes verbatim, same byte->API mapping as the
    // reference harness, but through the plain C entry point aiImportFileFromMemory.
    // This keeps the recorded PoC valid as the fuzzer's first input: the PoC is a
    // complete OBJ that already contains 'mtllib $$$___magic___$$$' etc.
    {
        const aiScene *sc = aiImportFileFromMemory(
            (const char *)data,
            (unsigned int)size,
            aiProcessPreset_TargetRealtime_Quality,
            nullptr);
        if (sc) {
            aiReleaseImport(sc);
        }
    }

    // --- Pass 2: build a container that STARTS inside the right dialect so the
    // fuzzer explores getColorRGBA directly, splicing the fuzz bytes into the
    // color-component field (the part that decides whether the MTL tail is
    // truncated mid-color). The MemoryIOSystem resolves 'mtllib m' to the file
    // "m" which we embed; but aiImportFileFromMemory only exposes one buffer,
    // so instead we embed the MTL directly as the OBJ-referenced inline content
    // by giving the whole buffer a color directive after an mtllib indirection
    // is not possible via a single memory buffer. Therefore we drive the OBJ
    // top-level 'mtllib' to the same single memory image: Assimp's MemoryIOSystem
    // maps ANY requested filename to the single buffer, so the MTL loaded by
    // getMaterialLib is this very buffer re-interpreted as MTL. We thus craft a
    // buffer that is a valid OBJ 'mtllib' line first, and whose own body, when
    // re-read as the MTL, ends mid-color.
    {
        // Carve a tiny control field from the fuzz bytes: how many color token
        // bytes to keep after "Kd ". Let the fuzzer own number/format.
        size_t take = data[0] % 8;              // 0..7 bytes of color payload
        size_t off = (size > 1) ? 1 : 0;
        size_t avail = size - off;
        if (take > avail) take = avail;

        // Container: OBJ header that triggers getMaterialLib, then an MTL-style
        // color directive whose component list is truncated.
        //   "mtllib x\n"   -> OBJ main parser 'm' -> getMaterialLib -> loads
        //                     the same memory buffer as MTL (MemoryIOSystem maps
        //                     every name to the one buffer).
        //   "Kd " + <few bytes, no trailing newline>  -> getColorRGBA off end.
        std::string buf;
        buf.reserve(64 + take);
        buf += "mtllib x\n";     // OBJ directive -> getMaterialLib
        buf += "newmtl a\n";     // establish a current material
        buf += "Kd ";            // diffuse color directive, components follow
        // Append the fuzzer-owned partial color payload (may be empty -> buffer
        // ends right at "Kd ", exercising the truncated-color assumption).
        for (size_t i = 0; i < take; ++i) {
            char c = (char)data[off + i];
            // avoid injecting an early newline so the color stays "incomplete";
            // but still let the fuzzer place spaces/digits/garbage.
            if (c == '\n' || c == '\r') c = ' ';
            buf.push_back(c);
        }
        // Deliberately NO trailing newline: buffer ends mid-color-directive.

        const aiScene *sc = aiImportFileFromMemory(
            buf.data(),
            (unsigned int)buf.size(),
            aiProcessPreset_TargetRealtime_Quality,
            "obj");
        if (sc) {
            aiReleaseImport(sc);
        }
    }

    return 0;
}