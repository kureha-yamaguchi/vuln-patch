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

// AI_MEMORYIO_MAGIC_FILENAME is the name MemoryIOSystem answers to; declared
// in MemoryIOWrapper.h which is pulled in transitively, but to be safe we
// spell the known magic literal directly as a local constant string used
// only to build OBJ text (not to re-implement any API).
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a little payload to work with.
    if (size < 4) {
        return 0;
    }

    // Build an OBJ container IN THE HARNESS that drives the getMaterialLib
    // self-reference path: an OBJ whose 'mtllib' directive points at the
    // in-memory magic filename, so the very same buffer is re-parsed as MTL.
    //
    // The first carved byte selects HOW the material library is referenced,
    // exercising the two resolution branches inside getMaterialLib():
    //   - direct magic name (Open succeeds on first try)
    //   - a bogus name (Open fails) so the fallback '<objname minus 3>mtl'
    //     path runs, which with the ".obj" hint also resolves to the magic
    //     buffer prefix. This is the ROUTE the fix could have hardened in
    //     getMaterialLib rather than in load().
    const uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    // The fuzzer owns the MTL-relevant bytes: the OBJ buffer, once re-opened
    // as the "material library", is re-parsed by ObjFileMtlImporter::load().
    // We splice the fuzz payload AFTER the mtllib line so that the first
    // MTL-relevant line the MTL parser sees comes from the fuzzer, before any
    // newmtl -> m_pCurrentMaterial stays nullptr unless the fuzzer emits
    // 'newmtl' (which routes through createMaterial, a not-yet-exercised fn).
    std::string obj;

    // Minimal valid-ish OBJ prefix so ObjMinSize is cleared and parseFile
    // reaches the 'm' (mtllib) branch early.
    obj += "o x\n";

    switch (sel & 0x3) {
        case 0:
            // Direct self-reference: name == magic -> MemoryIOSystem Open hit.
            obj += "mtllib ";
            obj += kMagic;
            obj += "\n";
            break;
        case 1:
            // Fallback path: bogus lib name so first Open fails, then
            // getMaterialLib falls back to '<objname minus 3>mtl'.
            obj += "mtllib nope_bogus_name\n";
            break;
        case 2:
            // mtllib with trailing junk/spaces, stresses name slicing in
            // getMaterialLib before the Open call.
            obj += "mtllib   ";
            obj += kMagic;
            obj += "   \n";
            break;
        default:
            // No mtllib at all: relies purely on OBJ parseFile path; lets the
            // fuzzer mutate toward the mtllib directive on its own.
            break;
    }

    // Now append the fuzz-controlled bytes verbatim. When the self-referential
    // material library is opened, THESE bytes are what the MTL importer reads
    // for its first property lines (d / Ns / Ni / Ka / Tf / map_* / disp / ...)
    // -- do NOT clamp them to safe values, hand the whole range to the fuzzer.
    obj.append(reinterpret_cast<const char *>(payload), payload_len);

    // Ensure a trailing newline so the last directive is a complete data line.
    obj.push_back('\n');

    // Initialise the library configuration once. Using the property-store
    // based import entry point drives a route the generic reference harness
    // does not take, and lets the material-split heuristics stay enabled so
    // createMaterial/getMaterialIndex can be reached when the fuzzer emits
    // 'newmtl'/'usemtl'.
    static aiPropertyStore *props = nullptr;
    if (!props) {
        props = aiCreatePropertyStore();
        if (props) {
            // Keep splitting-by-group/material behaviour explicit so the OBJ
            // parser's material-desc path (getMaterialDesc/getMaterialIndex)
            // is reachable as a sibling route.
            aiSetImportPropertyInteger(props, "IMPORT_OBJ_SKIP_MATERIAL",
                                       0 /* do not skip material parsing */);
        }
    }

    // Drive through aiImportFileFromMemoryWithProperties with the ".obj" hint.
    // This routes:
    //   aiImportFileFromMemoryWithProperties
    //     -> Importer::ReadFileFromMemory
    //       -> ObjFileImporter::InternReadFile
    //         -> ObjFileParser::parseFile
    //           -> ObjFileParser::getMaterialLib   (H4 target)
    //             -> ObjFileMtlImporter::load
    //               -> getFloatValue / getColorRGBA / getTexture
    const aiScene *scene = aiImportFileFromMemoryWithProperties(
        obj.c_str(),
        static_cast<unsigned int>(obj.size()),
        0u,                 // no post-processing: stay close to the parse site
        "obj",
        props);

    if (scene) {
        aiReleaseImport(scene);
    }

    return 0;
}