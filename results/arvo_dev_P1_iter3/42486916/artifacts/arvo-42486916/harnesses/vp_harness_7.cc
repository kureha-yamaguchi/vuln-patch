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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ---- ANCHOR ----
    // Keep the reference harness's exact byte-to-API mapping so the recorded
    // PoC remains a valid, crashing seed: pass (data, size) verbatim with a
    // null hint to ReadFileFromMemory. No prefix consumed, no re-encoding.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            data, size, aiProcessPreset_TargetRealtime_Quality, nullptr);
        (void)sc;
    }

    // ---- EXPLORE (NEW ROUTE) ----
    // Drive the SAME bytes through aiImportFileFromMemoryWithProperties, the C
    // entry point that no accepted harness exercises, forcing the OBJ importer
    // via an explicit "obj" hint. This pins the parse into the Obj/mtllib
    // region (ObjFileParser::parseFile -> getMaterialLib ->
    // ObjFileMtlImporter::load) deterministically rather than relying on
    // generic format sniffing, opening the H2 'd'-directive sub-path (where
    // *(m_DataIt+1..3) are read unchecked) to the fuzzer's mutations.
    //
    // To make this route provoke H2 specifically, we construct an .obj body
    // from the fuzz input that references a material library, and carve a
    // material-file-ending-in-a-'d'-directive out of the tail bytes. We do NOT
    // clamp the controlling directive bytes; we hand libFuzzer a shape it can
    // mutate so a lone 'd'/'di'/'dis' can land at the end of the .mtl buffer.
    if (size >= 4) {
        // Use a byte from the input to decide the trailing directive fragment
        // so mutations can sweep across 'd', 'di', 'dis', 'disp', etc.
        const char *frag;
        switch (data[0] & 0x03) {
            case 0:  frag = "d";   break;  // lone alpha directive at EOF
            case 1:  frag = "di";  break;  // partial "disp" prefix
            case 2:  frag = "dis"; break;  // one byte short of "disp"
            default: frag = "d ";  break;  // directive + space, no value
        }

        // Build an .obj that references an .mtl; the importer will try to open
        // the referenced mtl via the MemoryIOSystem. Since only one memory
        // file is registered, the fallback path in getMaterialLib is what
        // actually loads mtl content from the same buffer region. To exercise
        // the mtl parser directly through this route, hand it an obj whose
        // own trailing lines are the directive fragment; parseFile itself
        // shares the same end-of-buffer assumption on the switch dispatch.
        //
        // Compose: [fuzz payload as obj body] + newline + "mtllib x" + the
        // dangling directive fragment with NO trailing newline so the mtl/obj
        // line buffer ends immediately after the token.
        size_t bodyLen = size;
        size_t fragLen = std::strlen(frag);
        const char *prefix = "o x\n";
        size_t prefixLen = std::strlen(prefix);
        const char *mtldir = "\nmtllib x\n";
        size_t mtldirLen = std::strlen(mtldir);

        size_t total = prefixLen + bodyLen + mtldirLen + fragLen;
        char *buf = (char *)std::malloc(total + 1);
        if (buf) {
            size_t off = 0;
            std::memcpy(buf + off, prefix, prefixLen); off += prefixLen;
            std::memcpy(buf + off, data, bodyLen);      off += bodyLen;
            std::memcpy(buf + off, mtldir, mtldirLen);  off += mtldirLen;
            std::memcpy(buf + off, frag, fragLen);      off += fragLen;
            // Deliberately NO terminating newline after frag: the parsed line
            // ends right at the directive token, violating the "more bytes
            // follow" assumption in load()'s 'd' branch / parseFile switch.
            buf[off] = '\0';

            const aiScene *sc2 = aiImportFileFromMemoryWithProperties(
                buf, (unsigned int)total,
                aiProcessPreset_TargetRealtime_Quality, "obj", nullptr);
            if (sc2) {
                aiReleaseImport(sc2);
            }
            std::free(buf);
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}