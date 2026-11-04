#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <assimp/cexport.h>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// H3: buffer-end overread in ObjFileMtlImporter::load().
// Route: build an OBJ whose 'mtllib $$$___magic___$$$' re-opens the same
// in-memory buffer as the MTL. Make the (self-referenced) MTL region end
// exactly on a 'd'/'K'/'T'/'N'/'n' keyword prefix with no trailing bytes,
// so the unchecked *(m_DataIt+1..3) / ++m_DataIt;*m_DataIt reads run off
// the end of the buffer.
//
// New route vs the accepted set: we drive the bytes through
// aiImportFileFromMemoryWithProperties() with a real aiPropertyStore
// (a public C entry point none of the prior harnesses exercise), instead
// of Importer::ReadFileFromMemory directly.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Carve the controlling keyword prefix from the first byte. Bias toward
    // the keywords that trigger the unchecked overread, but let the fuzzer
    // explore the whole range.
    static const char kPrefixes[] = { 'd', 'K', 'T', 'N', 'n', 'k', 'i', 'm', 'b', 'r' };
    char prefix = kPrefixes[data[0] % (sizeof(kPrefixes) / sizeof(kPrefixes[0]))];

    // Second byte selects how many bytes of the keyword tail we keep, so the
    // buffer can end at m_DataIt, m_DataIt+1, m_DataIt+2 or m_DataIt+3.
    unsigned tail = data[1] % 4u;

    const uint8_t *payload = data + 2;
    size_t payloadSize = size - 2;

    // Assemble the OBJ/MTL self-referencing buffer. The OBJ parser sees the
    // mtllib line and re-opens THIS buffer as the MTL (via MemoryIOSystem's
    // magic filename). The MTL region begins right after the keyword we plant
    // and deliberately ends on/near a material-property prefix.
    std::string buf;

    // Optionally let the fuzzer inject arbitrary leading OBJ/MTL content so
    // mutations can discover other line orderings. Keep it modest.
    size_t leadLen = payloadSize;
    if (leadLen > 256) {
        leadLen = 256;
    }
    buf.append(reinterpret_cast<const char *>(payload), leadLen);
    if (!buf.empty() && buf.back() != '\n') {
        buf.push_back('\n');
    }

    // The mtllib directive that makes the importer reopen this very buffer.
    buf += "mtllib $$$___magic___$$$\n";

    // No 'newmtl' line before the property keyword: m_pCurrentMaterial stays
    // null. Plant a material-property keyword with its tail truncated to force
    // the end-of-buffer overread, and ensure the buffer ends exactly here
    // (no newline, no trailing data).
    switch (prefix) {
        case 'd': {
            // 'd' alone, or partial "dis"/"disp" probing *(m_DataIt+1..3).
            static const char *disp = "disp";
            buf.push_back('d');
            for (unsigned i = 0; i < tail && (i + 1) < 4; ++i) {
                buf.push_back(disp[i + 1]);
            }
            break;
        }
        case 'K':
        case 'k': {
            // 'K' then ++m_DataIt; *m_DataIt unchecked. Optionally add a/d/s/e.
            static const char comp[] = { 'a', 'd', 's', 'e' };
            buf.push_back(prefix);
            if (tail > 0) {
                buf.push_back(comp[tail % 4]);
            }
            break;
        }
        case 'T': {
            buf.push_back('T');
            if (tail > 0) {
                buf.push_back('f');
            }
            break;
        }
        case 'N':
        case 'n': {
            static const char comp[] = { 's', 'i', 'e' };
            buf.push_back(prefix);
            if (tail > 0) {
                buf.push_back(comp[tail % 3]);
            }
            break;
        }
        case 'i': {
            buf += "illum";
            break;
        }
        case 'm':
        case 'b':
        case 'r': {
            buf.push_back(prefix);
            break;
        }
        default:
            buf.push_back(prefix);
            break;
    }
    // Intentionally NO trailing newline / NUL: the buffer must terminate on
    // the keyword so the per-character reads walk past m_DataItEnd.

    // Route in through the C API entry point with a property store. This is a
    // public path (aiImportFileFromMemoryWithProperties) not exercised by the
    // existing harnesses, so it opens a distinct route into getMaterialLib ->
    // ObjFileMtlImporter::load even where the direct ReadFileFromMemory path
    // is already covered.
    aiPropertyStore *props = aiCreatePropertyStore();

    // Hint "obj" forces the OBJ importer selection regardless of content.
    const aiScene *scene = aiImportFileFromMemoryWithProperties(
        buf.data(),
        static_cast<unsigned int>(buf.size()),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        props);

    if (scene) {
        aiReleaseImport(scene);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    return 0;
}