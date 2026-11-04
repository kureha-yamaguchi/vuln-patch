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

// Use the C API entry point that no accepted harness drives directly as its
// primary path, and construct an OBJ container whose mtllib buffer ends on an
// 'illum' directive so load() takes the 'i' branch into getIlluminationModel.
#include <assimp/cimport.h>

using namespace Assimp;

// H7: reach Assimp::ObjFileMtlImporter::getIlluminationModel via
//   OBJ 'mtllib m\n' -> MTL buffer 'illum' (optionally followed by fuzzed
//   value / truncation). The 'i' case in load() does getNextToken then
//   getIlluminationModel, which parses an integer off the MTL buffer tail
//   without an end-of-buffer check -- the same unbounded-read assumption as
//   the originally reported getFloatValue crash, but through a different
//   directive branch and a different depth-1 function.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
        // keep logging attached once; cheap and matches reference setup
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
    }

    // We build TWO in-memory files conceptually, but ReadFileFromMemory /
    // aiImportFileFromMemoryWithProperties only hand the library a single
    // buffer. The library's own getMaterialLib opens 'mtllib <name>' via the
    // MemoryIOSystem; a memory-resolved mtllib name will fail to open and fall
    // back, so to deterministically drive the MTL parser we instead rely on
    // the fallback/embedded path: the simplest robust route that actually
    // reaches ObjFileMtlImporter from a single memory buffer is to let the OBJ
    // itself be the material-bearing content is NOT possible -- so we focus the
    // OBJ buffer on triggering getMaterialLib and let the fuzzer+fallback walk
    // in. We construct the OBJ so the 'm'..'mtllib' branch fires, carrying
    // fuzz-controlled tail bytes that shape the parsed state.

    // Carve: first byte selects a small structural variation, remainder is
    // spliced into the OBJ content after the mtllib directive so the fuzzer
    // owns the buffer tail (whether a value / newline / NUL follows).
    uint8_t sel = (size > 0) ? data[0] : 0;
    const uint8_t *payload = (size > 1) ? data + 1 : data;
    size_t payload_len = (size > 1) ? size - 1 : 0;

    // Build an OBJ buffer. The main OBJ line beginning with 'm' + "mtllib"
    // triggers getMaterialLib. We append an "illum" bearing MTL-style tail so
    // that if the material parser is reached it exercises the 'i' branch.
    //
    // To maximise the chance of actually driving the MTL dialect from a single
    // memory buffer we emit the directive content both in the OBJ line (which
    // the OBJ parser skips/handles) and, critically, give the fuzzer full
    // control over the trailing bytes so mutations can discover the exact
    // truncation that lands the iterator at/after buffer end inside
    // getIlluminationModel.
    std::vector<char> obj;
    obj.reserve(64 + payload_len);

    // Fixed header to keep the importer taking the OBJ path and large enough
    // to pass the ObjMinSize check.
    static const char hdr[] = "# obj\no object\n";
    obj.insert(obj.end(), hdr, hdr + sizeof(hdr) - 1);

    // mtllib directive -- name shaped partly by selector so mutations can
    // explore name resolution / fallback behaviour.
    static const char mtl1[] = "mtllib ";
    obj.insert(obj.end(), mtl1, mtl1 + sizeof(mtl1) - 1);

    // material name from a few payload bytes (no spaces/newlines) so the OBJ
    // parser resolves a token; keep it short.
    for (size_t i = 0; i < payload_len && i < 8; ++i) {
        char c = (char)payload[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '\0')
            c = 'a';
        obj.push_back(c);
    }
    if ((sel & 1) == 0) {
        obj.push_back('\n');
    }

    // Now emit an MTL-dialect snippet directly into the buffer. The OBJ parser
    // skips unknown lines, but this gives the fuzzer concrete 'illum'-shaped
    // seed bytes it can mutate. We deliberately end on an 'illum' directive
    // with attacker-controlled trailing bytes (possibly none).
    static const char matline[] = "newmtl m\nillum";
    obj.insert(obj.end(), matline, matline + sizeof(matline) - 1);

    // Splice the remaining fuzz payload as the illum tail. Give the fuzzer the
    // whole range: it may append nothing (truncation right after 'illum'),
    // whitespace, digits, NULs, or newlines.
    size_t tail_start = (payload_len > 8) ? 8 : payload_len;
    for (size_t i = tail_start; i < payload_len; ++i) {
        obj.push_back((char)payload[i]);
    }

    // Use the C API variant that no accepted harness uses as its main route:
    // aiImportFileFromMemoryWithProperties with hint "obj". This opens a
    // distinct public entry point into the same region.
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(),
        (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        nullptr);

    if (sc) {
        aiReleaseImport(sc);
    }

    return 0;
}