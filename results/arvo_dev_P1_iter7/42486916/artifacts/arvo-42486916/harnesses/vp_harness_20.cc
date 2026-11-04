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

// H8: Drive the AC3D text loader's AcGetString token reader, which trusts
// line-end / NUL terminators while scanning for a closing quote. We build a
// minimal AC3D container around the fuzz bytes (header + OBJECT + a 'name "...'
// token) so the library enters the AC3D dialect, then let the fuzzer vary the
// unterminated string field. We ALSO pass the raw (data,size) through the
// generic in-memory path with the "ac" hint so the recorded OBJ PoC still
// reaches the known getFloatValue route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // ----- Route 1 (new): construct an AC3D container around the fuzz bytes.
    // AC3D text format: starts with "AC3Db", then object/name tokens.
    // We splice the fuzz bytes into a 'name "..' string field that may lack
    // its closing quote, driving AcGetString past its terminator.
    {
        std::vector<char> ac;
        const char *hdr =
            "AC3Db\n"
            "MATERIAL \"m\" rgb 1 1 1 amb 0 0 0 emis 0 0 0 spec 0 0 0 shi 0 trans 0\n"
            "OBJECT world\n"
            "kids 1\n"
            "OBJECT poly\n"
            "name \"";
        ac.insert(ac.end(), hdr, hdr + std::strlen(hdr));

        // The fuzzer owns these bytes: the (possibly unterminated) string body.
        if (size > 0) {
            ac.insert(ac.end(),
                      reinterpret_cast<const char *>(data),
                      reinterpret_cast<const char *>(data) + size);
        }
        // Deliberately do NOT always append a closing quote / newline: half the
        // time leave the token open so AcGetString scans toward the buffer end.
        if (size & 1) {
            const char *tail = "\"\nnumvert 0\nkids 0\n";
            ac.insert(ac.end(), tail, tail + std::strlen(tail));
        }

        Importer importer;
        importer.ReadFileFromMemory(ac.data(), ac.size(),
                                    aiProcessPreset_TargetRealtime_Quality, "ac");
    }

    // ----- Route 2 (anchor): feed the raw PoC bytes unchanged, same mapping as
    // the reference harness, so the recorded OBJ/MTL self-reference PoC still
    // drives getFloatValue. Hint left null so the OBJ sniffer takes over.
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    return 0;
}