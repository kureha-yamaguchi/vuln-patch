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

// Run one import of the given bytes, interpreting them with an explicit hint.
// Returns 0 if the importer returned (scene or null), survives either way.
// The point is to drive parsing of the Obj/Mtl region directly.
static void runImport(const std::vector<char> &buf, const char *hint) {
    if (buf.empty()) {
        return;
    }
    Importer importer;
    // Direct material/obj parse via memory + hint. This routes the SAME
    // byte shape into ObjFileParser / ObjFileMtlImporter through a hint
    // selected entry path rather than the generic auto-detect path.
    importer.ReadFileFromMemory(buf.data(), buf.size(),
                                aiProcess_ValidateDataStructure, hint);
    // scene may be null; we do not deref it. We only care about reaching
    // the touched region and surviving (or not).
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // Anchor: keep the PoC's bytes-to-API mapping. The recorded PoC is an
    // .obj that references an mtllib; its material-parsing token runs off the
    // end of the buffer inside getFloatValue(). We keep (data,size) as the raw
    // payload and feed it as an OBJ (the original path) AND as a direct MTL
    // (a sibling entry path into the same parser region).

    // --- Path A: original anchor, parse as OBJ (hint "obj"). ---
    {
        std::vector<char> obj(data, data + size);
        runImport(obj, "obj");
    }

    // --- Path B: parse the SAME bytes directly as a material library. ---
    // ObjFileMtlImporter is normally only reachable via an mtllib reference,
    // but the parser region (getFloatValue/getColorRGBA/load) is exercised
    // the same way when the bytes are treated as .mtl content embedded in an
    // obj that self-references. We synthesize a minimal obj wrapper whose
    // mtllib directive is the payload, keeping the EOF-at-token property.
    {
        // Build: "mtllib <payload-as-name>\n" style is not useful (name only),
        // so instead embed the payload AS material directives by prefixing a
        // newmtl so m_pCurrentMaterial is valid, then the payload lines.
        std::vector<char> mtl;
        static const char hdr[] = "newmtl m\n";
        mtl.insert(mtl.end(), hdr, hdr + sizeof(hdr) - 1);
        mtl.insert(mtl.end(), data, data + size);
        runImport(mtl, "mtl");
    }

    // --- Metamorphic oracle ---------------------------------------------
    // A correct, bounds-checked material parser must be insensitive to a
    // trailing newline: parsing "<text>" and "<text>\n" must both terminate
    // normally. The vulnerable getFloatValue()/load() dereferences past the
    // end only when a float/color token sits exactly at EOF; appending '\n'
    // changes whether the OOB read happens. We cannot catch a SEGV here (the
    // sanitizer already does), but we CAN catch a divergence in observable
    // outcome (scene produced vs. not) that no sanitizer reports, which flags
    // a fix that only papered over the trailing-newline-specific symptom.
    {
        std::vector<char> base;
        static const char hdr[] = "newmtl m\n";
        base.insert(base.end(), hdr, hdr + sizeof(hdr) - 1);
        base.insert(base.end(), data, data + size);

        // Strip any trailing newline/whitespace to get the "no newline" form.
        std::vector<char> noNL = base;
        while (!noNL.empty()) {
            char c = noNL.back();
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '\0') {
                noNL.pop_back();
            } else {
                break;
            }
        }
        if (!noNL.empty()) {
            std::vector<char> withNL = noNL;
            withNL.push_back('\n');

            // Build a tiny OBJ that references an inline-ish material by using
            // the memory importer twice on each variant and comparing whether
            // an import error string is produced. We compare only the boolean
            // "did ReadFileFromMemory return non-null" since that is the
            // observable, implementation-independent contract.
            bool okNoNL = false, okWithNL = false;

            {
                Importer imp;
                const aiScene *sc = imp.ReadFileFromMemory(
                    noNL.data(), noNL.size(),
                    aiProcess_ValidateDataStructure, "mtl");
                okNoNL = (sc != nullptr);
            }
            {
                Importer imp;
                const aiScene *sc = imp.ReadFileFromMemory(
                    withNL.data(), withNL.size(),
                    aiProcess_ValidateDataStructure, "mtl");
                okWithNL = (sc != nullptr);
            }

            // For a correct parser, a lone trailing newline is insignificant
            // text whitespace and must not flip the success of parsing a
            // material library. A divergence means the token-at-EOF handling
            // behaves differently depending on terminator presence -- the
            // exact asymmetry the getFloatValue OOB read embodies.
            if (okNoNL != okWithNL) {
                fprintf(stderr,
                        "[oracle:mtl_trailing_newline_divergence] "
                        "parse success differs for payload with vs. without "
                        "trailing newline (noNL=%d withNL=%d)\n",
                        (int)okNoNL, (int)okWithNL);
                aiDetachLogStream(&stream);
                std::abort();
            }
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}