#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace Assimp;

// H6: AC3D text dialect. AcSkipToNextToken only logs on EOF and keeps
// scanning. Build an AC3D container in the harness, splice the fuzz bytes
// in at a token position, and give the tail NO trailing whitespace/EOL so
// the scanners run into end-of-data.
static const char *const kAcPrefixes[] = {
    // bare header, fuzzer owns everything after it
    "AC3Db\n",
    // material line, fuzzer owns the remaining material tokens
    "AC3Db\nMATERIAL ",
    // object chain, ending in a numeric token that has no terminator
    "AC3Db\nOBJECT world\nkids 1\nOBJECT poly\nnumvert ",
    // object with vertices and a surface; fuzzer owns the refs section
    "AC3Db\nOBJECT poly\nname \"p\"\nnumvert 3\n0 0 0\n1 0 0\n0 1 0\n"
    "numsurf 1\nSURF 0x10\nmat 0\nrefs ",
    // fuzzer owns the object type token itself
    "AC3Db\nOBJECT ",
    // header with no newline: the versiontoken itself ends at EOF
    "AC3D",
};
static const size_t kNumPrefixes = sizeof(kAcPrefixes) / sizeof(kAcPrefixes[0]);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    // First byte selects which AC3D container skeleton to prepend; the rest
    // of the bytes are the raw token payload that the fuzzer owns. This keeps
    // the PoC-style "bytes go straight into the parsed buffer" mapping while
    // steering execution into the AC3D token scanner (AcSkipToNextToken /
    // SkipSpaces on a buffer with no trailing terminator).
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    const char *prefix = kAcPrefixes[selector % kNumPrefixes];
    const size_t prefixLen = std::strlen(prefix);

    std::vector<uint8_t> buf;
    buf.reserve(prefixLen + payloadLen);
    buf.insert(buf.end(), prefix, prefix + prefixLen);
    buf.insert(buf.end(), payload, payload + payloadLen);

    if (buf.empty()) {
        return 0;
    }

    // Route through the public in-memory API with the "ac" hint so the AC3D
    // importer branch is taken. Deliberately no trailing newline is appended:
    // the buffer ends mid-token so the AC3D scanners run to end-of-data.
    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        buf.data(), buf.size(),
        aiProcessPreset_TargetRealtime_Quality, "ac");
    (void)sc;

    return 0;
}