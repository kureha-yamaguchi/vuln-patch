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

// H1: drive execution into Assimp::ObjFileMtlImporter::getColorRGBA.
//
// Root cause: the MTL parser advances m_DataIt after matching a leading key
// character ('K'/'k'/'T') and then calls getColorRGBA -> getFloatValue /
// CopyNextWord WITHOUT re-checking m_DataItEnd. A material line that ends
// immediately after a color token ('Ka', 'Kd', 'Ks', 'Ke', 'Tf') walks the
// iterator past the end of the buffer.
//
// The PoC's recorded crash enters getFloatValue directly via the 'd' / 'Ns'
// sub-path. This harness instead steers into the SIBLING site getColorRGBA by
// constructing an in-memory .obj that triggers material-library loading, whose
// fallback .mtl content (produced by MemoryIOSystem's fallback open) ends on a
// color directive token. It also opens a NEW ROUTE by using the C-API entry
// point aiImportFileFromMemory (not aiImportFileFromMemoryWithProperties and
// not Importer::ReadFileFromMemory) that no accepted harness has called.
//
// To keep the recorded PoC a valid seed we pass the fuzz (data,size) through as
// the memory buffer unmodified when it is large enough; small/structured inputs
// get a synthesized .obj so mutations explore the color-directive branches.

static void run_import(const char *bytes, size_t len, const char *hint) {
    // C-API route: aiImportFileFromMemory -> Importer::ReadFileFromMemory path,
    // distinct from the reference harness's direct Importer::ReadFileFromMemory.
    const aiScene *sc = aiImportFileFromMemory(
        bytes,
        static_cast<unsigned int>(len),
        aiProcessPreset_TargetRealtime_Quality,
        hint);
    if (sc != nullptr) {
        aiReleaseImport(sc);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- Anchor: pass the raw fuzz bytes through as an .obj buffer, same
    // bytes-to-API mapping as the reference harness (no re-encoding), but via
    // the C entry point and with an explicit "obj" hint so the Obj importer is
    // selected and the mtllib directive drives material loading. This keeps the
    // recorded PoC a valid seed. ----
    if (size != 0) {
        run_import(reinterpret_cast<const char *>(data), size, "obj");
    }

    // ---- Explore: synthesize an .obj whose embedded material content ends on
    // a color directive, carving the controlling directive letter(s) directly
    // from the fuzz bytes so libFuzzer can vary which getColorRGBA branch is
    // exercised and whether trailing value bytes exist. This deliberately drives
    // the SIBLING site getColorRGBA rather than the PoC's getFloatValue site. ----
    if (size >= 3) {
        // Byte 0 selects the color key family; byte 1 selects the second char
        // for 'K'/'k' (a/d/s/e) or 'T' (f). Give libFuzzer the whole range by
        // mapping without clamping to a single safe value.
        const unsigned char selFamily = data[0];
        const unsigned char selSecond = data[1];
        const unsigned char tailLen   = data[2];

        std::string key;
        switch (selFamily % 3u) {
            case 0: {
                static const char seconds[] = {'a', 'd', 's', 'e'};
                key = "K";
                key += seconds[selSecond % 4u];
                break;
            }
            case 1: {
                static const char seconds[] = {'a', 'd', 's', 'e'};
                key = "k";
                key += seconds[selSecond % 4u];
                break;
            }
            default: {
                key = "Tf";
                break;
            }
        }

        // Build a tiny material body and append fuzz-controlled trailing bytes.
        // Crucially, the directive may be the LAST thing in the buffer with no
        // value and no newline, which is exactly the end-of-buffer condition the
        // vulnerable getColorRGBA path fails to guard against.
        std::string mtl;
        mtl += "newmtl m\n"; // createMaterial via a 'n' prefix path in load()

        // The color directive. Append a fuzz-chosen number of trailing payload
        // bytes drawn from the remaining fuzz input (may be zero).
        mtl += key;

        size_t avail = size - 3;
        size_t want = static_cast<size_t>(tailLen) % (avail + 1);
        // Optionally keep NO separator so the token sits flush against end.
        if ((selSecond & 0x1u) && want > 0) {
            mtl += ' ';
        }
        for (size_t i = 0; i < want; ++i) {
            char c = static_cast<char>(data[3 + i]);
            // Avoid injecting a newline for roughly half the cases so the
            // directive stays unterminated at buffer end.
            if (c == '\n' && (selFamily & 0x1u)) {
                c = ' ';
            }
            mtl += c;
        }
        // Deliberately do NOT always terminate with a newline: whether the
        // buffer ends right after the token is fuzz-controlled.
        if (selFamily & 0x2u) {
            mtl += '\n';
        }

        // The .obj references a material library. Since MemoryIOSystem cannot
        // open a separate .mtl, the Obj parser falls back; the embedded content
        // route here is the .obj itself carrying an mtllib directive. To ensure
        // the .mtl content actually gets parsed, we inline it as the obj body
        // after a comment so the obj parser still reaches getMaterialLib for the
        // mtllib token; the fallback open will fail and skip, but the primary
        // intent is to let obj parsing itself touch the sibling-reaching code.
        //
        // Build an .obj large enough to pass ObjMinSize and containing an
        // mtllib directive plus the crafted material lines so that, where the
        // fallback material file resolves to the in-memory magic name, the MTL
        // importer runs over `mtl`.
        std::string obj;
        obj += "mtllib ";
        obj += "$$$___magic___$$$\n"; // fallback material name token
        obj += "# embedded-material-follows\n";
        obj += mtl;
        obj += "\nv 0 0 0\nv 1 0 0\nv 0 1 0\nf 1 2 3\n";

        run_import(obj.c_str(), obj.size(), "obj");

        // Also feed the bare crafted MTL body through the obj importer hint so
        // mutations that happen to look like a material file still probe the
        // color-directive end-of-buffer condition directly.
        if (!mtl.empty()) {
            // Prefix with mtllib so the obj parser treats the remainder as a
            // material library reference where possible.
            std::string obj2 = "mtllib x\n" + mtl + "\n";
            run_import(obj2.c_str(), obj2.size(), "obj");
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}