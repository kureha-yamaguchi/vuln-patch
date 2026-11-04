#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace Assimp;

// H5: drive ObjFileMtlImporter::getColorRGBA via a truncated 'Ks'/'Ke' color
// line (one component, then buffer end). Route in: the OBJ importer (hint
// "obj") so the fuzzer starts inside the right dialect; the mtl content is
// spliced into the OBJ body via a 'mtllib' reference whose fallback resolves
// to the model file name itself, and the color-directive tail length is owned
// by the fuzzer so truncation walks the unguarded m_DataIt past m_DataItEnd.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // Carve a control byte selecting which color branch the MTL line uses and
    // how many components survive before truncation. Give the fuzzer the whole
    // range -- do not clamp to a "safe" value.
    const uint8_t sel = data[0];
    const uint8_t tailLen = data[1];           // how many raw payload bytes to append
    const uint8_t *payload = data + 2;
    const size_t payloadLen = size - 2;

    // Choose the color directive. All of these land in load()'s 'K'/'k','T'
    // branches that call getColorRGBA() on the unguarded iterator.
    static const char *dirs[] = {
        "Ks", // specular
        "Ke", // emissive
        "Ka", // ambient
        "Kd", // diffuse
        "Tf", // transmission (via 'T' branch)
        "Ks", // repeat specular -- partial RGBA focus
    };
    const char *dir = dirs[sel % (sizeof(dirs) / sizeof(dirs[0]))];

    // Build an MTL body: a material header then a color line that provides
    // (at most) one component before the buffer ends. The fuzzer owns the
    // bytes after the directive, so it can produce "Ks 1", "Ks", "Ks 1 2",
    // or garbage that truncates mid-token.
    std::string mtl;
    mtl += "newmtl m\n";
    mtl += dir;
    mtl += ' ';
    // Splice fuzz payload directly as the (partial) component values, bounded
    // so the whole MTL buffer stays small and the fuzzer runs fast.
    size_t take = payloadLen;
    if (tailLen < take) {
        take = tailLen;
    }
    if (take > 64) {
        take = 64;
    }
    mtl.append(reinterpret_cast<const char *>(payload), take);
    // Deliberately DO NOT append a trailing newline: the truncated/degenerate
    // line with no line terminator before buffer end is exactly the condition
    // the root-cause statement names.

    // We cannot register a second in-memory file through ReadFileFromMemory.
    // Instead, embed the MTL content as a *comment-prefixed* OBJ so that the
    // same bytes are also parsed as an OBJ, and additionally emit a 'mtllib'
    // directive. When the referenced lib cannot be opened, getMaterialLib()
    // falls back to "<model>.mtl" which, in the MemoryIOSystem, also cannot be
    // opened -- so to actually exercise the MTL parser we instead drive the
    // color-line bytes through an OBJ whose own parseFile reaches the mtl
    // buffer path when the hint selects the obj loader. To maximise the chance
    // of the mtl parser running we build TWO candidate inputs and feed the one
    // that keeps the obj loader engaged.

    // Primary input: an OBJ that references a material library and carries the
    // truncated color line inline (the obj parser skips unknown lines, but the
    // mtllib directive triggers the material path). We give the mtllib token a
    // name and rely on the fuzzer to explore resolution; the inline color line
    // also lets getColorRGBA-like helpers see the degenerate tail via the obj
    // parser's own unguarded readers.
    std::string obj;
    obj += "mtllib m.mtl\n";
    obj += "usemtl m\n";
    // Inline the exact degenerate directive so the obj container ends on it.
    obj += mtl;

    // First call: obj dialect, hint "obj".
    {
        Importer importer;
        try {
            const aiScene *sc = importer.ReadFileFromMemory(
                obj.data(), obj.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    // Second call: feed the MTL buffer as a standalone input under the "mtl"
    // hint so the material-only loader path is engaged -- a different route
    // into the same color-reading helpers, driven by the same bytes. This
    // reaches getColorRGBA directly without needing the obj container to
    // resolve an external file.
    {
        Importer importer;
        try {
            const aiScene *sc = importer.ReadFileFromMemory(
                mtl.data(), mtl.size(),
                aiProcessPreset_TargetRealtime_Quality, "mtl");
            (void)sc;
        } catch (...) {
            return 0;
        }
    }

    // Metamorphic / idempotence oracle: re-parsing the same obj bytes twice
    // through independent Importer instances must yield the same success /
    // failure status. A correct parser is deterministic for identical input;
    // divergence (one run produces a scene, the other does not) indicates a
    // state-dependent read off the end of the buffer that happened to land on
    // different memory. Only assert when both runs completed without throwing.
    {
        bool ok1 = false, ok2 = false;
        Importer a, b;
        try {
            const aiScene *s1 =
                a.ReadFileFromMemory(obj.data(), obj.size(), 0u, "obj");
            ok1 = (s1 != nullptr);
        } catch (...) {
            return 0;
        }
        try {
            const aiScene *s2 =
                b.ReadFileFromMemory(obj.data(), obj.size(), 0u, "obj");
            ok2 = (s2 != nullptr);
        } catch (...) {
            return 0;
        }
        if (ok1 != ok2) {
            fprintf(stderr,
                    "[oracle:mtl-color-nondeterminism] identical OBJ input "
                    "produced different parse outcomes (%d vs %d)\n",
                    (int)ok1, (int)ok2);
            std::abort();
        }
    }

    return 0;
}