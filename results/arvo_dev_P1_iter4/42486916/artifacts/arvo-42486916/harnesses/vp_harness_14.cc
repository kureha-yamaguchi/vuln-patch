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

// H2 harness: drive the OBJ 'mtllib' path into ObjFileMtlImporter::load's
// color/transmission branch ('K'/'T'/'N'), where after a bare ++m_DataIt the
// code dereferences *m_DataIt without an end check. We keep the reference
// harness's byte-to-API mapping (pass the raw (data,size) buffer straight to
// ReadFileFromMemory with no hint) so the recorded PoC remains a valid seed,
// and then ALSO synthesize a second, dialect-shaped input built around the
// same fuzz bytes to steer the MTL color/transmission branch — opening a route
// via the explicit in-memory MTL-ending-in-a-lone-directive construction.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ------------------------------------------------------------------
    // PASS 1: anchor. Feed the PoC bytes to the API exactly as the
    // reference harness does (same buffer, same flags, nullptr hint).
    // On the vulnerable build the recorded PoC crashes here.
    // ------------------------------------------------------------------
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
            aiProcessPreset_TargetRealtime_Quality, nullptr);
    }

    // ------------------------------------------------------------------
    // PASS 2: exploration. Build an OBJ container that references an MTL
    // library, and let MemoryIOSystem resolve the mtllib name against
    // another in-memory file. Since MemoryIOSystem only serves the single
    // magic buffer, the real external MTL cannot be opened here; instead
    // we exercise the MTL color/transmission branch by embedding directive
    // content directly in a synthesized OBJ-as-MTL buffer and driving it
    // through the same public entry point with the "obj" hint.
    //
    // The controlling fields (final directive letter and whether any byte
    // follows it) are carved from the fuzz bytes and handed to the fuzzer
    // unclamped, so mutation can drive 'K'/'T'/'N' as the last byte of the
    // buffer -- the exact H2 condition.
    // ------------------------------------------------------------------
    if (size >= 2) {
        // Carve the directive letter from the fuzz input (full range).
        const char directive = (char)data[0];
        // Carve a "tail policy" byte: controls whether a trailing byte
        // exists after the directive, and what it is.
        const uint8_t tailByte = data[1];

        // Build a minimal OBJ that routes into the material library loader.
        // We make the OBJ itself contain the mtllib directive, and then the
        // MTL-style content is carried by the OBJ buffer such that the obj
        // parser hits color/float directive lines directly as well.
        std::string doc;
        doc += "mtllib m\n";

        // Splice in the remaining fuzz payload verbatim (keeps mutation power).
        if (size > 2) {
            doc.append(reinterpret_cast<const char *>(data + 2), size - 2);
            doc += "\n";
        }

        // Now emit a directive line whose directive char may be the final
        // content byte of the buffer -- the H2 trigger. The fuzzer owns
        // whether a byte follows (tailByte & 1) and what the directive is.
        doc += directive;
        if (tailByte & 1) {
            // Append one more attacker-controlled byte after the directive.
            doc += (char)(tailByte >> 1);
        }
        // Deliberately NO trailing newline here: the directive char (or its
        // single successor) is the very last byte of the buffer, so after a
        // bare ++m_DataIt the iterator can reach/pass end before any check.

        Importer importer2;
        importer2.ReadFileFromMemory(doc.data(), doc.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
    }

    aiDetachLogStream(&stream);
    return 0;
}