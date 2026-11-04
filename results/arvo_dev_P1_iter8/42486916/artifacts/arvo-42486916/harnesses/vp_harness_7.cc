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

// Build an OBJ container that references an external mtllib, and let the
// MemoryIOSystem serve the .mtl content back. The in-memory IO system only
// has ONE file (the memory buffer itself), so the mtllib Open() will fail
// and fall back to the "<file>.mtl" fallback name -- which, under the memory
// IO magic filename, also resolves to the same single buffer. To reliably
// reach getColorRGBA we instead embed the whole thing as one OBJ whose
// material-library line points at the memory magic file, so the parser
// re-reads the same buffer as the material file and walks its 'Ks'/'Ke'
// color branches.
//
// Route differences vs. accepted harnesses:
//   * uses the C API aiImportFileFromMemory + aiCreatePropertyStore /
//     aiReleasePropertyStore (not called by any accepted harness)
//   * drives the color branch (getColorRGBA) with truncated partial-RGBA
//     lines carved from the fuzz bytes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) {
        return 0;
    }

    // Carve a few control bytes the fuzzer fully owns.
    // dir: selects which color/truncation shape we emit.
    const uint8_t dir = data[0];
    // how many of the payload bytes to splice in as the "value tail"
    size_t tailLen = (size_t)data[1];
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;
    if (tailLen > payloadLen) {
        tailLen = payloadLen;
    }

    // Build the material directive. We deliberately emit only partial RGBA
    // components (one value then end) to drive getColorRGBA off the end.
    // The directive letter is chosen so load() takes a color branch:
    //   'Ka','Kd','Ks','Ke','Tf'
    const char *colorDirs[] = { "Ks", "Ke", "Ka", "Kd", "Tf" };
    const char *cd = colorDirs[dir % 5];

    // Compose a full OBJ-level buffer. We put the material directives inline
    // as if this were the material file; the OBJ parser will ignore unknown
    // 'K'/'T' lines, so to actually parse them as a material we rely on the
    // same memory buffer being re-opened as the mtllib fallback. To keep the
    // PoC byte-to-API mapping intact and still reach the color path, we
    // construct a buffer that the MTL importer will parse directly: the
    // reference PoC reaches the MTL importer via "mtllib <name>". We emit
    // that mtllib directive followed by material lines; when the mtllib open
    // fails the parser falls through, but the primary crash route here is the
    // MTL parser invoked on the buffer content. We give it both: an OBJ
    // "mtllib" line AND inline material color lines so that whichever buffer
    // is handed to ObjFileMtlImporter contains a truncated color directive.

    // Build the synthetic file.
    // Layout:
    //   mtllib <magic token>\n
    //   newmtl m\n
    //   <colorDir> <partial value, possibly truncated, NO trailing newline>
    // Ending the file in the middle of a color line is what violates the
    // "data remains after directive" assumption in getColorRGBA.
    char *buf = (char *)malloc(payloadLen + 256);
    if (!buf) {
        return 0;
    }
    size_t off = 0;

    // mtllib line referencing a bogus token -> fallback material parse path
    static const char *mtllibLine = "mtllib ___m___\n";
    memcpy(buf + off, mtllibLine, strlen(mtllibLine));
    off += strlen(mtllibLine);

    static const char *newmtlLine = "newmtl m\n";
    memcpy(buf + off, newmtlLine, strlen(newmtlLine));
    off += strlen(newmtlLine);

    // The truncated color directive. Emit "Ks" then a space then the fuzzed
    // tail (which may contain partial numeric text, spaces, or nothing) and
    // deliberately NOT a newline, so the iterator runs to end during the
    // repeated getFloatValue calls inside getColorRGBA.
    buf[off++] = cd[0];
    buf[off++] = cd[1];
    buf[off++] = ' ';
    if (tailLen > 0) {
        memcpy(buf + off, payload, tailLen);
        off += tailLen;
    }
    // No trailing newline: file ends mid color-value line.

    // ---- Route A: C API via a property store (new entry point) -----------
    {
        aiPropertyStore *props = aiCreatePropertyStore();
        const aiScene *sc = aiImportFileFromMemoryWithProperties(
            buf, (unsigned int)off,
            aiProcessPreset_TargetRealtime_Quality,
            "obj", props);
        (void)sc;
        if (props) {
            aiReleasePropertyStore(props);
        }
    }

    // ---- Route B: same buffer, but also append a FULL color line after a
    // newline, then a truncated one, to exercise the partial-RGBA branch
    // where g/b are missing after a valid r. This drives getColorRGBA past
    // its first getFloatValue into the second/third with no data left. ----
    {
        char *buf2 = (char *)malloc(off + 64);
        if (buf2) {
            size_t o2 = 0;
            memcpy(buf2 + o2, buf, off);
            o2 += off;
            // Terminate the previous line, then a color directive with exactly
            // one numeric component and immediate EOF -> missing g/b.
            buf2[o2++] = '\n';
            buf2[o2++] = cd[0];
            buf2[o2++] = cd[1];
            buf2[o2++] = ' ';
            buf2[o2++] = '1';
            // EOF: getColorRGBA reads r=1, then walks off for g and b.

            const aiScene *sc2 = aiImportFileFromMemory(
                buf2, (unsigned int)o2,
                aiProcessPreset_TargetRealtime_Quality,
                "obj");
            (void)sc2;
            free(buf2);
        }
    }

    free(buf);
    return 0;
}