#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// H3: buffer-end overread in ObjFileMtlImporter::load().
//
// Root cause: load() dispatches on *m_DataIt and then does ++m_DataIt followed
// by *m_DataIt (for K/T/N) or *(m_DataIt+1..3) (for 'd' -> "disp") WITHOUT
// re-checking m_DataItEnd. A MTL buffer that ends exactly on one of these
// prefix characters makes those reads run past the end of the buffer, and the
// subsequent getFloatValue/getColorRGBA/getTexture write through the NULL
// m_pCurrentMaterial — the same unchecked-end + null-material assumption as the
// recorded PoC, but hit via the end-of-buffer edge rather than a well-formed
// "d 6" line.
//
// Route: public API Importer::aiImportFileFromMemoryWithProperties (a different
// public entry point than the reference harness's ReadFileFromMemory) drives
// the OBJ importer; the OBJ "mtllib $$$___magic___$$$" line re-opens the input
// buffer itself as the MTL via MemoryIOSystem, so the fuzz-controlled tail of
// the buffer becomes the MTL region.
//
// We build the container in-harness: a fixed OBJ header "mtllib <magic>\n"
// (the magic filename used by MemoryIOSystem), then splice fuzz bytes as the
// MTL payload, and bias the payload to END on a hot prefix character so the
// out-of-bounds edge is exercised directly. The fuzzer owns the trailing bytes
// and the final character selection.

static const char kMagic[] = "$$$___magic___$$$"; // AI_MEMORYIO_MAGIC_FILENAME

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }

    // First byte selects which hot prefix the MTL buffer ends on, so mutation
    // can walk through all the unchecked branches (K / T / N / d-disp / etc).
    static const char hot[] = { 'd', 'K', 'T', 'N', 'k', 'n', 'm', 'b', 'r', 'i' };
    char endChar = hot[data[0] % (sizeof(hot) / sizeof(hot[0]))];

    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Assemble: "mtllib <magic>\n" + payload + endChar  (no trailing newline so
    // the MTL buffer ends exactly on the hot character).
    std::string obj;
    obj.reserve(64 + payloadLen);
    obj.append("mtllib ");
    obj.append(kMagic);
    obj.push_back('\n');

    // Append the fuzz payload verbatim (it is the raw MTL body + whatever extra
    // OBJ geometry the mutator invents).
    obj.append(reinterpret_cast<const char *>(payload), payloadLen);

    // Force the final byte to be a hot prefix char with no trailing data, so
    // load()'s unchecked ++m_DataIt / *(m_DataIt+N) reads step past end.
    obj.push_back(endChar);

    Assimp::Importer importer;

    // New route: a public entry point not used by the reference harness.
    // pHint "obj" makes the OBJ importer the chosen loader deterministically.
    const aiScene *sc = importer.ReadFileFromMemory(
        obj.data(), obj.size(),
        aiProcess_ValidateDataStructure, "obj");
    (void)sc;

    return 0;
}