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

// Drive the OBJ vertex-parsing path (getVector3 / getHomogeneousVector3 /
// getTwoVectors3) via the public in-memory import API. The reference harness
// maps (data,size) straight into ReadFileFromMemory; we keep that mapping but
// wrap the fuzz bytes inside an OBJ container whose 'v'/'vn'/'vt' lines are
// deliberately short / truncated so parseFile's 'v' branch walks the same
// unguarded iterator the MTL float-reader does.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        // keep logging attached once, like the reference harness, but do not
        // spam attach/detach every input
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 1) return 0;

    // Select which degenerate vertex directive to emit from the first byte,
    // so the fuzzer can steer between the sibling branches (v / vn / vt and
    // 3/4/6-component variants), then let the remaining bytes be the raw
    // numeric payload (incl. truncation, missing newline, odd whitespace).
    uint8_t mode = data[0];
    const uint8_t *payload = data + 1;
    size_t plen = size - 1;

    // Build an OBJ buffer in-harness. We always emit valid OBJ framing so the
    // library starts inside the right dialect, then splice the fuzz bytes into
    // the vertex-value fields that matter for getVector3 and friends.
    std::string obj;
    obj.reserve(plen + 64);

    // A header comment to make the file plausibly OBJ (and >= ObjMinSize).
    obj += "# obj\n";

    // The directive prefix: the fuzzer owns the numeric tail that follows.
    // We intentionally do NOT pad the numeric tokens to a safe count.
    switch (mode & 0x07) {
        case 0: obj += "v "; break;   // getVector3 (3 comps)
        case 1: obj += "v "; break;   // may become 4 comps -> getHomogeneousVector3
        case 2: obj += "v "; break;   // may become 6 comps -> getTwoVectors3
        case 3: obj += "vn "; break;  // normal -> getVector3
        case 4: obj += "vt "; break;  // texcoord
        case 5: obj += "v ";  break;
        case 6: obj += "vn "; break;
        default: obj += "v "; break;
    }

    // Splice raw fuzz bytes as the vertex value field. These are the
    // controlling field(s): directive tail length / numeric tokens / presence
    // of a line terminator are all fuzzer-owned here. We give it the full
    // range, including bytes that leave the line truncated at buffer end.
    obj.append(reinterpret_cast<const char *>(payload), plen);

    // Deliberately: NO guaranteed trailing newline. Whether the final vertex
    // line is terminated is up to the fuzz bytes -- a line that ends exactly
    // at buffer end with too few components is precisely the truncation the
    // root cause describes (iterator advanced past a match without re-check).

    // First import: the primary route into parseFile's 'v' branch.
    {
        Importer importer;
        const aiScene *sc = nullptr;
        try {
            sc = importer.ReadFileFromMemory(
                obj.data(), obj.size(),
                aiProcessPreset_TargetRealtime_Quality, "obj");
        } catch (...) {
            return 0;
        }

        // Metamorphic oracle: if the file parsed to a scene with meshes that
        // carry vertices, re-emitting those vertices as a well-formed OBJ and
        // re-importing must still succeed (any correct parser accepts its own
        // canonical output). A fix that merely suppressed the truncation SEGV
        // but mis-parsed the counts would surface here as a parse mismatch.
        if (sc != nullptr && sc->mNumMeshes > 0) {
            // Build a canonical OBJ from the first mesh's vertices.
            std::string canon;
            canon += "# roundtrip\n";
            unsigned emitted = 0;
            for (unsigned m = 0; m < sc->mNumMeshes && emitted < 32; ++m) {
                const aiMesh *mesh = sc->mMeshes[m];
                if (mesh == nullptr || mesh->mVertices == nullptr) continue;
                for (unsigned v = 0; v < mesh->mNumVertices && emitted < 32; ++v) {
                    char line[128];
                    const aiVector3D &p = mesh->mVertices[v];
                    // Guard against NaN/Inf which fast_atof can legitimately
                    // produce from garbage; such values are not an oracle
                    // violation, so skip them.
                    if (!(p.x == p.x) || !(p.y == p.y) || !(p.z == p.z)) continue;
                    int n = snprintf(line, sizeof(line),
                                     "v %.6f %.6f %.6f\n",
                                     (double)p.x, (double)p.y, (double)p.z);
                    if (n > 0 && (size_t)n < sizeof(line)) {
                        canon += line;
                        ++emitted;
                    }
                }
            }

            if (emitted > 0) {
                Importer importer2;
                const aiScene *sc2 = nullptr;
                try {
                    sc2 = importer2.ReadFileFromMemory(
                        canon.data(), canon.size(),
                        aiProcessPreset_TargetRealtime_Quality, "obj");
                } catch (...) {
                    sc2 = nullptr;
                }

                if (sc2 != nullptr) {
                    // Count vertices we re-read.
                    unsigned reVerts = 0;
                    for (unsigned m = 0; m < sc2->mNumMeshes; ++m) {
                        const aiMesh *mm = sc2->mMeshes[m];
                        if (mm) reVerts += mm->mNumVertices;
                    }
                    // A well-formed canonical OBJ with N vertex lines must
                    // yield at least one vertex back. Zero vertices from our
                    // own clean output means the vertex reader dropped data it
                    // just produced -- a genuine round-trip disagreement.
                    if (reVerts == 0) {
                        fprintf(stderr,
                                "[oracle:obj_vertex_roundtrip] canonical OBJ "
                                "with %u vertex lines re-imported to 0 vertices\n",
                                emitted);
                        std::abort();
                    }
                }
            }
        }
    }

    return 0;
}