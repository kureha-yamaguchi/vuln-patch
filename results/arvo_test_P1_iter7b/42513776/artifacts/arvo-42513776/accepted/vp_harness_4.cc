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

// Route-in header: aiImportFileFromMemoryWithProperties lives in Assimp.cpp
// and is declared in cimport.h (already included above). It is a DIFFERENT
// public entry point into Importer::ReadFileFromMemory than the reference
// harness's direct Importer::ReadFileFromMemory call, so it opens a new route
// into the MD5 region while still anchoring on the same bytes-to-API mapping.
#include <assimp/config.h>

using namespace Assimp;

// H4: MD5Parser::MD5Parser — drive a file that passes ParseHeader cleanly
// (valid "MD5Version 10\n" plus a command-line line) then ends mid-section,
// so the unbounded Skip* scanners in the ParseSection loop (reached from the
// constructor after ParseHeader) walk off the end of the heap buffer.
//
// We build the fixed valid header prefix in the harness and splice the fuzz
// bytes into the section-body field, letting libFuzzer own what follows the
// header. The pHint "md5mesh" routes InternReadFile -> LoadMD5MeshFile ->
// MD5Parser, which is the assigned site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need at least a little payload to splice into the section body.
    if (size < 1) {
        return 0;
    }

    // Fixed, valid header prefix that passes ParseHeader:
    //   "MD5Version 10\n"   -> version check + SkipLine
    //   command-line line   -> the manual while(!IsLineEnd(*buffer++)) loop
    //                          plus the trailing SkipSpacesAndLineEnd
    // After that the constructor enters the ParseSection loop, where the
    // fuzz-owned bytes (possibly an unterminated section token) are scanned.
    static const char kHeader[] =
        "MD5Version 10\n"
        "commandline \"\"\n";
    const size_t headerLen = sizeof(kHeader) - 1; // exclude NUL

    // Build the in-memory file: valid header prefix + raw fuzz bytes.
    // We deliberately do NOT append a trailing newline or NUL so that a
    // file ending mid-section stays unterminated — the controlling condition.
    std::vector<uint8_t> buf;
    buf.reserve(headerLen + size);
    buf.insert(buf.end(),
               reinterpret_cast<const uint8_t *>(kHeader),
               reinterpret_cast<const uint8_t *>(kHeader) + headerLen);
    buf.insert(buf.end(), data, data + size);

    // NEW ROUTE: use the C public entry point
    // aiImportFileFromMemoryWithProperties (code/Common/Assimp.cpp) rather
    // than the reference harness's Importer::ReadFileFromMemory. It flows
    // into the same Importer::ReadFileFromMemory -> MD5 region but through a
    // call no accepted harness makes, and lets us pass an explicit property
    // store and the "md5mesh" hint to anchor the dialect.
    aiPropertyStore *props = aiCreatePropertyStore();

    const aiScene *scene = aiImportFileFromMemoryWithProperties(
        reinterpret_cast<const char *>(buf.data()),
        static_cast<unsigned int>(buf.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "md5mesh",
        props);

    if (scene) {
        aiReleaseImport(scene);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    return 0;
}