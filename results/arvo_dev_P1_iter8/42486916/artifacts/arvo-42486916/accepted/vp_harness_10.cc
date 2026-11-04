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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time log setup (mirrors reference harness).
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size == 0) {
        return 0;
    }

    // --- Pass 1: ANCHOR ---------------------------------------------------
    // Exactly the reference harness byte-to-API mapping: pass (data,size)
    // straight through with a null hint so the recorded PoC still reaches
    // the known OBJ->mtllib->ObjFileMtlImporter path and crashes the
    // vulnerable build immediately.
    {
        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
            (void)sc;
        } catch (...) {
            // The library's own fuzz target lets exceptions be swallowed by
            // the exception region; be defensive here too.
            return 0;
        }
    }

    // --- Pass 2: EXPLORE getMaterialDesc via the OBJ 'usemtl' branch ------
    // Build a real OBJ container in-memory whose last line is a truncated
    // 'usemtl' directive. parseFile()'s 'u' branch calls getNameNoSpace and
    // then getMaterialDesc(), which scans m_DataIt forward assuming a token
    // follows 'usemtl'. We splice the fuzzer-owned bytes in AFTER the
    // keyword so the fuzzer controls the directive tail / truncation point.
    //
    // We also prepend a minimal vertex line so the OBJ is non-degenerate and
    // the parser actually enters its line loop (and so the file clears the
    // ObjMinSize check in InternReadFile).
    {
        std::string obj;
        obj.reserve(size + 64);

        // A couple of real vertices so parseFile exercises the 'v' branch too
        // (getVector3 etc.) before hitting the material directive.
        obj += "v 0 0 0\n";
        obj += "v 1 0 0\n";
        obj += "v 0 1 0\n";
        obj += "f 1 2 3\n";

        // The material-desc directive. We keep 'usemtl' intact so the
        // name == "usemtl" branch fires, then append the raw fuzz bytes as
        // the (possibly truncated / degenerate) material-name tail with NO
        // trailing newline, so the token reader can walk toward the buffer
        // end exactly as the root-cause statement describes.
        obj += "usemtl ";
        obj.append(reinterpret_cast<const char *>(data), size);

        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                obj.data(), obj.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    // --- Pass 3: EXPLORE getMaterialDesc with the directive as the LAST
    // byte (no name at all), which is the most aggressive truncation the
    // 'usemtl' path can hit. Use the fuzz bytes as a preamble body so the
    // fuzzer can still steer which earlier directives run before we end on a
    // bare 'usemtl'. ----------------------------------------------------
    {
        std::string obj;
        obj.reserve(size + 32);

        // Minimum content so the file is accepted.
        obj += "o x\n";
        // Fuzzer-owned preamble (may contain its own directives / newlines).
        obj.append(reinterpret_cast<const char *>(data), size);
        // End on a bare 'usemtl' with absolutely nothing after it.
        obj += "\nusemtl";

        try {
            Importer importer;
            const aiScene *sc = importer.ReadFileFromMemory(
                obj.data(), obj.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    return 0;
}