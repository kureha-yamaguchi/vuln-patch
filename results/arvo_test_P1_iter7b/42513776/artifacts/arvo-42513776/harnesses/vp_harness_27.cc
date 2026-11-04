#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Public C API entry into the MD5 region via properties store — a route not
// taken by the accepted ReadFileFromMemory harness. We route the input into
// the md5mesh dialect by splicing the fixed "MD5Version 10" header (which makes
// ParseHeader take the unbounded SkipSpacesAndLineEnd / manual IsLineEnd loop)
// with raw fuzz bytes, so the scan overruns when the file ends mid-token with
// no terminating newline.

using namespace Assimp;

// New-route public entry points that no accepted harness exercises for this
// region. aiImportFileFromMemoryWithProperties IS used by another harness, so
// here we use aiImportFileFromMemory (no props) plus the C++ SetPropertyInteger
// config path to vary how InternReadFile dispatches (mCconfigNoAutoLoad), which
// drives the single-file md5mesh branch distinctly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    // Build the md5mesh container in the harness: fixed header bytes that steer
    // the library into ParseHeader's unbounded scan, then splice the fuzz bytes
    // into the fields that matter (the version-line remainder and whatever
    // follows), with NO trailing newline so the scan can run off the end.
    //
    // We deliberately carve one control byte from the fuzz input: whether to
    // include the mandatory space after "MD5Version", which changes exactly how
    // far TokenMatch / SkipSpaces advance before the unbounded loop starts.
    static const char kMagic[] = "MD5Version";
    const size_t magicLen = sizeof(kMagic) - 1; // "MD5Version"

    if (size < 1) {
        return 0;
    }

    // Carve a control byte (do NOT clamp to a "safe" value — give the fuzzer
    // the whole range so it can explore both the version-present and
    // version-truncated branches of ParseHeader).
    const uint8_t ctrl = data[0];
    const uint8_t *payload = data + 1;
    const size_t payloadLen = size - 1;

    // Assemble: "MD5Version" + optional " 10" + payload, no trailing newline.
    std::string buf;
    buf.reserve(magicLen + 8 + payloadLen);
    buf.append(kMagic, magicLen);

    // ctrl low bits decide how much of a valid version prefix we emit, so the
    // fuzzer can land the end-of-buffer exactly at different scan points.
    switch (ctrl & 0x3) {
        case 0: /* nothing after the magic — scan may overrun immediately */ break;
        case 1: buf.append(" ");    break;   // space then straight into payload
        case 2: buf.append(" 10");  break;   // full valid version, no newline
        case 3: buf.append(" 10 "); break;   // version + trailing space
    }

    // Splice raw fuzz bytes directly (no re-encoding) so mutations of the PoC
    // flow straight into the buffer the MD5 parser walks.
    buf.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Route 1: C++ Importer with a config toggle that forces the single-file
    // md5mesh dispatch path in InternReadFile (mCconfigNoAutoLoad), a call
    // sequence the accepted harnesses do not perform.
    {
        Importer importer;
        importer.SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", (ctrl & 0x4) != 0);
        importer.ReadFileFromMemory(buf.data(), buf.size(),
                                    aiProcessPreset_TargetRealtime_Quality,
                                    "md5mesh");
    }

    // Route 2: the C API without a property store — aiImportFileFromMemory is a
    // distinct public entry (NOT aiImportFileFromMemoryWithProperties) that
    // threads the same bytes through the same ParseHeader scan via a different
    // top-level function. Drives the new route to completion on the fixed build.
    {
        const aiScene *sc = aiImportFileFromMemory(
            buf.data(),
            static_cast<unsigned int>(buf.size()),
            aiProcess_Triangulate,
            "md5mesh");
        if (sc) {
            aiReleaseImport(sc);
        }
    }

    return 0;
}