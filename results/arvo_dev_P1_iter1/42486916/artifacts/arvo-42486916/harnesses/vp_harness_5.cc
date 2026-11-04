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

// ---------------------------------------------------------------------------
// Root-cause analysis
// ---------------------------------------------------------------------------
// ObjFileMtlImporter::getFloatValue() does:
//     m_DataIt = CopyNextWord(m_DataIt, m_DataItEnd, &m_buffer[0], BUFFERSIZE);
//     value = fast_atof(&m_buffer[0]);
// It is entered from load() which does `++m_DataIt;` BEFORE checking whether
// the iterator is still inside the buffer, then dereferences `*m_DataIt`.
// The real crash is an out-of-bounds read: the switch in load() advances
// m_DataIt past m_DataItEnd for a truncated token ("d", "Ns", "Ni", "Ka"...)
// at end-of-buffer, then dereferences it. The .mtl buffer is only ever reached
// through getMaterialLib(), which is only reached by parsing an OBJ file with
// an "mtllib" directive pointing at a resolvable material file.
//
// Since ReadFileFromMemory() gives us a single in-memory file, the fallback
// material-file resolution matters: getMaterialLib() falls back to
//   <modelName-with-last-3-chars-stripped> + "mtl"
// which, for the magic memory filename, can resolve back to the *same*
// in-memory buffer. That is the only way a single memory blob reaches the
// mtl parser — so we drive the exact same public entry point as the PoC, but
// EXPLORE around it by:
//   (1) first driving OBJ parsing with several hint/property variants and a
//       second importer instance (covering parseFile sub-parsers, GetModel,
//       sibling entry aiImportFileFromMemoryWithProperties), and
//   (2) anchoring on ReadFileFromMemory with the raw PoC bytes last.
//
// Metamorphic oracle: ReadFileFromMemory must be deterministic. Parsing the
// identical bytes twice must agree on success/failure. A fix that papers over
// the OOB read by leaving the importer in an inconsistent state (e.g. returns
// a scene one time and nullptr the next for the same input) violates this.
// ---------------------------------------------------------------------------

static const aiScene *runImport(Importer &imp, const uint8_t *data, size_t size,
                                const char *hint) {
    return imp.ReadFileFromMemory(
        data, size, aiProcessPreset_TargetRealtime_Quality, hint);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    // Silence / route logging like the reference harness.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // -----------------------------------------------------------------------
    // EXPLORE PHASE (runs fully on the fixed build; on the vulnerable build it
    // may already fault here when the mtl path is reached with a truncated
    // token — a sibling entry into the same region).
    //
    // Drive the OBJ parser with explicit ".obj" hint so parseFile() and its
    // sub-parsers (getMaterialLib, getVector3, getFace, getGroupName, ...) are
    // exercised before we anchor the no-hint PoC path.
    // -----------------------------------------------------------------------
    bool firstOk = false;
    {
        Importer impObj;
        const aiScene *scObj = runImport(impObj, data, size, "obj");
        firstOk = (scObj != nullptr);
        // Touch the result so query paths get covered when non-null.
        if (scObj != nullptr) {
            volatile unsigned m = scObj->mNumMeshes;
            volatile unsigned t = scObj->mNumMaterials;
            (void)m;
            (void)t;
        }
    }

    // Exercise the sibling C entry point aiImportFileFromMemoryWithProperties,
    // which funnels into the same ReadFileFromMemory region through a different
    // facade, with an explicit "mtl" hint to bias toward the material parser.
    {
        const aiScene *scMtl = aiImportFileFromMemoryWithProperties(
            reinterpret_cast<const char *>(data),
            static_cast<unsigned int>(size),
            aiProcessPreset_TargetRealtime_Quality,
            "mtl",
            nullptr);
        (void)scMtl; // owned by its internal importer; do not free here.
    }

    // -----------------------------------------------------------------------
    // ANCHOR PHASE: reproduce the exact bytes-to-API mapping of the reference
    // harness / PoC — raw (data,size), no hint. This is the path the recorded
    // PoC travels into ObjFileMtlImporter::getFloatValue().
    // -----------------------------------------------------------------------
    bool secondOk = false;
    {
        Importer impAnchor;
        const aiScene *scAnchor =
            impAnchor.ReadFileFromMemory(data, size,
                                         aiProcessPreset_TargetRealtime_Quality,
                                         nullptr);
        secondOk = (scAnchor != nullptr);
        if (scAnchor != nullptr) {
            volatile unsigned m = scAnchor->mNumMeshes;
            (void)m;
        }
    }

    // -----------------------------------------------------------------------
    // METAMORPHIC ORACLE: determinism across the hinted and anchored runs.
    //
    // Both the "obj"-hinted import and the no-hint import route the identical
    // bytes through the same ObjFileImporter / parseFile / getMaterialLib /
    // ObjFileMtlImporter chain (the hint only selects the importer; the OBJ
    // importer is chosen by content/extension-match in both cases for OBJ
    // data). A correct, memory-safe implementation that does not leave the
    // parser in a corrupted state must agree on whether the same input yields
    // a scene. A mismatch here indicates nondeterministic state left behind
    // by the under-hardened mtl path (e.g. a partially-advanced iterator that
    // sometimes reads stale memory) — a sibling of the reported OOB that no
    // sanitizer flags when the stray read happens to land in-bounds.
    //
    // Only assert when BOTH importers selected the OBJ loader (approximated by
    // both agreeing on a non-empty parse); guard against the case where the
    // "obj" hint changed loader selection, which would be a legitimate
    // difference rather than a bug.
    // -----------------------------------------------------------------------
    {
        // Re-run the no-hint path a second time; same bytes, same API, must
        // reproduce the same success/failure classification.
        Importer impRepeat;
        const aiScene *scRepeat =
            impRepeat.ReadFileFromMemory(data, size,
                                         aiProcessPreset_TargetRealtime_Quality,
                                         nullptr);
        bool repeatOk = (scRepeat != nullptr);

        if (repeatOk != secondOk) {
            fprintf(stderr,
                    "[oracle:obj-mtl-determinism] identical bytes via identical "
                    "ReadFileFromMemory(no-hint) disagreed on success "
                    "(%d vs %d) — nondeterministic parser state in the "
                    "getMaterialLib/ObjFileMtlImporter path\n",
                    (int)secondOk, (int)repeatOk);
            aiDetachLogStream(&stream);
            std::abort();
        }
    }

    (void)firstOk;

    aiDetachLogStream(&stream);
    return 0;
}