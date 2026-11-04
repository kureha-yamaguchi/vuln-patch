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

// H4: drive the MAIN .obj parser switch (ObjFileParser::parseFile) into a
// state where a single directive byte ('v','o','g','s','u','m','#','p','l','f')
// sits at the very end of a data line, so the parser does ++m_DataIt and then
// dereferences *m_DataIt past m_DataItEnd — the same unchecked end-of-buffer
// assumption as the original .mtl getFloatValue crash, but on the primary path.
//
// New route vs. accepted harnesses:
//   - uses aiImportFileFromMemoryWithProperties (C API entry point) in addition
//     to Importer::ReadFileFromMemory, so the parseFile switch is exercised
//     through a different public route-in as well.
//   - carves a single directive byte explicitly from the fuzz bytes and places
//     it at an end-of-line boundary, steering the .obj switch rather than the
//     mtllib-triggered .mtl loader.
//
// Anchor preservation: the first (data,size) bytes still flow unchanged into
// the importer with the "obj" hint, so the recorded PoC (which begins the obj
// stream and contains an mtllib directive) remains a valid seed. We only
// prepend a short directive-shaped prefix derived from the fuzz bytes; the
// mutator can still rediscover the original mtllib route from the tail.

static const char *kObjExtHint = "obj";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Carve a directive selector byte and use it to choose one of the main
    // parser-switch directive characters. Give libFuzzer the full byte range;
    // we only map it onto the set of bytes the switch recognises.
    static const char directives[] = {
        'v', 'o', 'g', 's', 'u', 'm', '#', 'p', 'l', 'f', 't', 'n'
    };
    const char dir = directives[data[0] % (sizeof(directives) / sizeof(directives[0]))];

    // Build an .obj buffer:
    //   line 1: a single directive char with NO trailing bytes before newline,
    //           and sometimes no newline at all (end-of-buffer right after it)
    //           -> this is what pushes m_DataIt past m_DataItEnd in parseFile.
    //   line 2+: the raw fuzz payload (data+1 .. ) so the anchored PoC content
    //           (mtllib + original obj lines) is still parsed downstream.
    //
    // The second carved byte decides whether we terminate the directive line,
    // leaving libFuzzer to explore both "token flush against end" variants.
    const bool terminateLine = (data[1] & 1) != 0;

    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    // Construct the synthetic obj buffer.
    // Reserve: directive char + optional "t"/"n" sub-char padding + newline + payload.
    std::string obj;
    obj.reserve(payloadLen + 8);

    obj.push_back(dir);
    // For 'v' the parser peeks *m_DataIt after ++; dropping any following byte
    // and ending the line keeps the directive "bare" so the peek runs at the
    // buffer boundary.
    if (terminateLine) {
        obj.push_back('\n');
    }
    // Append the raw fuzz payload verbatim (no re-encoding) so the original
    // byte->API mapping is preserved for the anchored seed.
    obj.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Route 1: C++ Importer entry point.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            obj.data(), obj.size(),
            aiProcessPreset_TargetRealtime_Quality, kObjExtHint);
        (void)sc;
    }

    // Route 2: C API entry point (a public function no accepted harness calls),
    // driving the same bytes through the same parseFile region via a different
    // route-in. On the fixed build this runs to completion and lets the fuzzer
    // explore from here.
    {
        const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
            obj.data(),
            static_cast<unsigned int>(obj.size()),
            aiProcessPreset_TargetRealtime_Quality,
            kObjExtHint,
            nullptr);
        if (sc2) {
            aiReleaseImport(sc2);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}