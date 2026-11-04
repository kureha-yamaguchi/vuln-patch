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

// H9: iterator-overrun variant of ObjFileMtlImporter::load.
//
// Root cause: load() does `++m_DataIt` for the 'd','K','N','T' branches and
// then dereferences *m_DataIt (directly, or indirectly via getFloatValue ->
// CopyNextWord, or getColorRGBA) WITHOUT first checking m_DataIt != m_DataItEnd.
// A material-property line that is the very last thing in the MTL buffer, with
// no trailing newline / byte, walks the iterator one-past-end.
//
// New route: we drive the input through the C entry point
// aiImportFileFromMemoryWithProperties together with a property store created
// via aiCreatePropertyStore -- a public entry point / function pair that the
// accepted C++ Importer::ReadFileFromMemory harnesses do not exercise.
//
// We build the OBJ container ourselves: a self-referential 'mtllib' pointing at
// the memory-IO magic name, so the OBJ buffer is re-parsed as MTL. The fuzzer
// owns the trailing selector byte and the exact buffer length (hence whether
// the property line is truncated right at the end).

static const char *kMagic = "$$$___magic___$$$";

// Build a self-referential OBJ whose MTL-parsed tail ends in a lone selector.
static std::string buildObj(uint8_t selector, const uint8_t *extra,
                            size_t extraLen, bool truncate) {
    std::string s;
    // mtllib pointing at the memory-IO magic file -> re-parses this buffer as MTL
    s += "mtllib ";
    s += kMagic;
    s += "\n";

    // Optional fuzzer-controlled filler lines (kept MTL-inert-ish; any leading
    // byte that isn't a property char just gets skipLine'd).
    if (extra && extraLen) {
        for (size_t i = 0; i < extraLen; ++i) {
            char c = (char)extra[i];
            if (c == '\0') c = '.';
            s += c;
        }
        s += "\n";
    }

    // The property line that triggers the ++m_DataIt-then-deref pattern.
    // Map selector to one of the vulnerable leading chars.
    char lead;
    switch (selector % 5) {
        case 0: lead = 'd'; break; // alpha  -> getFloatValue
        case 1: lead = 'N'; break; // Ns/Ni  -> getFloatValue
        case 2: lead = 'K'; break; // Ka/Kd  -> getColorRGBA
        case 3: lead = 'T'; break; // Tf     -> getColorRGBA
        default: lead = 'n'; break; // ne/Ns -> getFloatValue / createMaterial
    }

    if (truncate) {
        // Buffer ends EXACTLY on the single lead char: no following byte.
        s += lead;
    } else {
        // Provide one qualifier char then stop (second ++ over the end).
        s += lead;
        s += (selector & 1) ? 's' : 'a';
    }
    return s;
}

static void runOne(const std::string &obj, aiPropertyStore *props) {
    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        obj.data(), (unsigned int)obj.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj", props);
    if (sc) {
        aiReleaseImport(sc);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise logging once.
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 1) {
        return 0;
    }

    // Carve: first byte selects the vulnerable property branch; the remainder
    // is fuzzer-owned filler spliced into the MTL body.
    uint8_t selector = data[0];
    const uint8_t *extra = (size > 1) ? data + 1 : nullptr;
    size_t extraLen = (size > 1) ? size - 1 : 0;

    // New route / new project function: build a property store via the C API.
    aiPropertyStore *props = aiCreatePropertyStore();

    // Anchor-then-explore. First drive the TRUNCATED variant: buffer ends on a
    // lone 'd'/'K'/'N'/'T', which is the H9 one-past-end read overrun -- a
    // sibling of the recorded NULL-material SEGV, same assumption (no bound /
    // no current material checked in load()).
    std::string truncObj = buildObj(selector, extra, extraLen, /*truncate=*/true);
    runOne(truncObj, props);

    // Explore: non-truncated property line (two-char qualifier). This exercises
    // the same branches but with a byte following the ++, probing the second
    // unchecked dereference (e.g. *(m_DataIt+2/+3) in the 'd'/"disp" test).
    std::string fullObj = buildObj(selector, extra, extraLen, /*truncate=*/false);
    runOne(fullObj, props);

    if (props) {
        aiReleasePropertyStore(props);
    }

    return 0;
}