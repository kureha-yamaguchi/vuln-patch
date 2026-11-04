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

// H2: drive the MTL parser's 'K'/'T'/'N' color/transmission branch in
// ObjFileMtlImporter::load() so the directive character is the LAST byte of
// the MTL buffer. After `++m_DataIt`, `*m_DataIt` is dereferenced to pick the
// sub-directive without an end check -> OOB read before any helper runs.
//
// Route: ReadFileFromMemory(hint "obj") -> ObjFileImporter -> ObjFileParser
//        -> getMaterialLib -> MemoryIOSystem resolves the embedded MTL buffer
//        -> ObjFileMtlImporter::load().
//
// Anchor: the OBJ file references its own in-memory magic name via 'mtllib',
// so the MTL "file" is the embedded buffer itself, and we control its tail.
//
// The reference harness passes (data, size) straight to ReadFileFromMemory
// with a null hint. We keep the SAME raw bytes available: we splice the fuzz
// bytes into the MTL buffer tail (the controlling field) while emitting the
// fixed OBJ/MTL scaffold that forces the color/transmission branch.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    // The MemoryIOSystem resolves any filename that begins with the magic
    // marker back to the single in-memory buffer. Using that marker as the
    // mtllib target makes the OBJ reference its own buffer as the MTL file,
    // so the fuzz-controlled tail below is what ObjFileMtlImporter parses.
    // The magic marker string is "$$$___magic___$$$" (AI_MEMORYIO_MAGIC_FILENAME).
    static const char *kMagic = "$$$___magic___$$$";

    // Carve a directive-selector byte from the fuzz input; give the fuzzer the
    // full range of directive letters so it can land on 'K'/'T'/'N'/'n' (the
    // color/transmission branch) as well as anything else.
    char directive = 'K';
    if (size >= 1) {
        directive = (char)data[0];
    }

    // Build the container in the harness: an OBJ that points mtllib at the
    // self-referential magic name, followed by an MTL section that ends with a
    // lone directive char (and optional fuzz-controlled trailing bytes).
    std::string doc;
    doc.reserve(size + 128);

    // --- OBJ portion: trigger getMaterialLib via 'mtllib <magic>' ---
    doc += "mtllib ";
    doc += kMagic;
    doc += "\n";

    // A 'newmtl' so load() has a current material to populate, then the
    // controlling directive. We place the directive char as the LAST content
    // byte (no following newline) so that after `++m_DataIt` the iterator is
    // at/after m_DataItEnd and the sub-directive dereference reads OOB.
    doc += "newmtl m\n";

    // Append any remaining fuzz bytes verbatim as additional MTL content so
    // libFuzzer mutations can vary the tail (more directives, partial colors,
    // embedded NULs, etc.). This is the raw-byte anchor region.
    if (size > 1) {
        doc.append(reinterpret_cast<const char *>(data + 1), size - 1);
    }

    // Finally, force the tail to end exactly on the directive character with
    // nothing after it: this is the precise condition H2 needs.
    doc += directive;

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        doc.data(), doc.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj");
    (void)sc;

    return 0;
}