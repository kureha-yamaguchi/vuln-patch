#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>
#include <assimp/MemoryIOWrapper.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Assimp;

// Route H5: instead of ReadFileFromMemory (hint-less, content-sniffed), install a
// MemoryIOSystem ourselves and call Importer::ReadFile directly with an explicit
// MD5 dialect extension and the MD5 "no anim autoload" option toggled. This
// reaches MD5Parser -> ParseHeader/ParseSection -> SkipSpacesAndLineEnd along
// a different public entry point and option path. A second pass splices the fuzz
// bytes behind a valid MD5 header so the section-loop scanners see a buffer
// that ends mid-token. Finally, the reference-style anchored call is made.

static const char *kExts[3] = {"md5mesh", "md5anim", "md5camera"};

static void RunViaMemoryIO(const uint8_t *buf, size_t len, const char *ext,
                           bool noAutoLoad, unsigned int flags) {
    if (!buf || len == 0) return;
    Importer importer;
    importer.SetPropertyBool("IMPORT_MD5_NO_ANIM_AUTOLOAD", noAut
oLoad);

    // Build the magic in-memory filename the way the project expects.
    static const size_t BufSize = 256;
    char fbuff[BufSize];
    ai_snprintf(fbuff, BufSize, "%s.%s", AI_MEMORYIO_MAGIC_FILENAME, ext);

    // Install a MemoryIOSystem directly (route not taken by ReadFileFromMemory
    // in the accepted harnesses, driven through Importer::ReadFile(string)).
    importer.SetIOHandler(new MemoryIOSystem(buf, len, nullptr));
    (void)importer.ReadFile(std::string(fbuff), flags);
    // Importer owns the IOSystem; let destructor clean up.
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    // Carve a dialect selector and option bit from the first bytes, giving the
    // fuzzer the full range (no clamping to a "safe" value).
    const char *ext = kExts[data[0] % 3];
    bool noAutoLoad = (data[1] & 1) != 0;

    const uint8_t *payload = data + 2;
    size_t plen = size - 2;

    // --- Route 1: raw fuzz bytes as the whole MD5 file, explicit dialect ---
    RunViaMemoryIO(payload, plen, ext, noAutoLoad,
                   aiProcessPreset_TargetRealtime_Quality);

    // --- Route 2: valid MD5 header prefix + fuzz payload with NO trailing
    // newline, so the header/section scanners (SkipSpacesAndLineEnd via the
    // ParseSection/SkipLine chain) run off the end of the buffer mid-token.
    {
        static const char hdr[] = "MD5Version 10\ncommandline \"";
        std::vector<uint8_t> composed;
        composed.reserve(sizeof(hdr) - 1 + plen);
        composed.insert(composed.end(), hdr, hdr + (sizeof(hdr) - 1));
        composed.insert(composed.end(), payload, payload + plen);
        // Deliberately NOT NUL-terminated and NOT newline-terminated: the
        // buffer ends on the last fuzz byte.
        RunViaMemoryIO(composed.data(), composed.size(), ext, noAutoLoad,
                       aiProcessPreset_TargetRealtime_Quality);
    }

    // --- Anchor: reproduce the recorded PoC's own bytes-to-API mapping so the
    // seed stays valid for this harness (content-sniffed, hint-less path).
    {
        Importer importer;
        (void)importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    return 0;
}