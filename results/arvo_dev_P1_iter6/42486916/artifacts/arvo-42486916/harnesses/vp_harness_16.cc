#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

using namespace Assimp;

// H9: B3DImporter::ReadBB3D — parallel sibling loader.
//
// Root-cause class: a container loader trusts a file-supplied count/index
// without a bounds check, then dereferences through it. In ReadBB3D the
// "Fix nodes/meshes/bones" loop indexes _meshes[node->mMeshes[j]] with a
// mesh index that came straight out of the NODE chunk, never clamped to
// _meshes.size(). A NODE referencing a mesh index >= number of meshes
// produces an out-of-range access — the same "trust file length/index"
// assumption the OBJ MTL path shows with material state.
//
// Route: ReadFileFromMemory with the hint "b3d". We build a BB3D binary
// container in the harness (magic "BB3D", version int, then child chunks)
// and splice the fuzzer bytes into the fields that matter (the NODE's
// mesh index and chunk sizes), giving the fuzzer the whole range.

namespace {

void put_tag(std::vector<uint8_t> &out, const char tag[4]) {
    out.insert(out.end(), tag, tag + 4);
}

void put_i32(std::vector<uint8_t> &out, int32_t v) {
    uint8_t b[4];
    std::memcpy(b, &v, 4); // B3D is little-endian; harness host assumed LE
    out.insert(out.end(), b, b + 4);
}

void put_f32(std::vector<uint8_t> &out, float v) {
    uint8_t b[4];
    std::memcpy(b, &v, 4);
    out.insert(out.end(), b, b + 4);
}

// A chunk is: 4-byte tag, 4-byte size (bytes of body), body.
// We let the caller optionally override the size field with a fuzzer value
// to also exercise the ChunkSize()/ExitChunk() length arithmetic.
void begin_chunk(std::vector<uint8_t> &out, const char tag[4], size_t &sizePos) {
    put_tag(out, tag);
    sizePos = out.size();
    put_i32(out, 0); // placeholder
}

void end_chunk(std::vector<uint8_t> &out, size_t sizePos) {
    int32_t bodyLen = (int32_t)(out.size() - sizePos - 4);
    uint8_t b[4];
    std::memcpy(b, &bodyLen, 4);
    std::memcpy(&out[sizePos], b, 4);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Carve controlling fields explicitly; give the fuzzer the full range.
    // Layout of carved header (bail out if too small):
    //   [0..3]  version (int)
    //   [4..7]  mesh index referenced by NODE   <-- the dangerous field
    //   [8..11] number of BRUS brushes claimed
    //   [12]    whether to emit a MESH chunk at all (0 => _meshes empty)
    //   [13]    size-field corruption toggle for NODE chunk
    //   [14..]  remainder: spliced as raw brush/texture payload bytes
    if (size < 16) {
        return 0;
    }

    int32_t version = 0;
    std::memcpy(&version, data + 0, 4);

    int32_t meshIndex = 0;
    std::memcpy(&meshIndex, data + 4, 4);

    int32_t brusCount = 0;
    std::memcpy(&brusCount, data + 8, 4);

    uint8_t emitMesh = data[12];
    uint8_t corruptNodeSize = data[13];

    const uint8_t *payload = data + 16;
    size_t payloadLen = size - 16;

    std::vector<uint8_t> b3d;
    b3d.reserve(256 + payloadLen);

    // Outer BB3D chunk.
    size_t bb3dSize;
    begin_chunk(b3d, "BB3D", bb3dSize);
    put_i32(b3d, version);

    // Optional TEXS / BRUS to populate _textures / _materials, feeding the
    // same index-trust code paths that follow from ReadBRUS().
    {
        size_t texsSize;
        begin_chunk(b3d, "TEXS", texsSize);
        // One texture record: name(string NUL-term) + flags + blend + x,y,z,w
        const char *tn = "t";
        b3d.insert(b3d.end(), tn, tn + 1);
        b3d.push_back(0);
        put_i32(b3d, 0); // flags
        put_i32(b3d, 0); // blend
        put_f32(b3d, 0); // x_pos
        put_f32(b3d, 0); // y_pos
        put_f32(b3d, 1); // x_scale
        put_f32(b3d, 1); // y_scale
        put_f32(b3d, 0); // rotation
        end_chunk(b3d, texsSize);
    }

    {
        size_t brusSize;
        begin_chunk(b3d, "BRUS", brusSize);
        // n_texs header (int), then brush records. Keep n_texs small but
        // let the file-claimed brush count come from the fuzzer.
        put_i32(b3d, 1); // n_texs per brush
        int32_t claimed = brusCount & 0x7; // bound for speed, still varied
        if (claimed < 0) claimed = 0;
        for (int32_t i = 0; i < claimed; ++i) {
            const char *bn = "b";
            b3d.insert(b3d.end(), bn, bn + 1);
            b3d.push_back(0);
            put_f32(b3d, 1); // red
            put_f32(b3d, 1); // green
            put_f32(b3d, 1); // blue
            put_f32(b3d, 1); // alpha
            put_f32(b3d, 0); // shininess
            put_i32(b3d, 0); // blend
            put_i32(b3d, 0); // fx
            put_i32(b3d, -1); // texture id
        }
        end_chunk(b3d, brusSize);
    }

    // Optionally emit a MESH so _meshes is non-empty but SMALL, so a
    // fuzzer-controlled NODE mesh index can still be out of range.
    if (emitMesh & 1) {
        size_t meshSize;
        begin_chunk(b3d, "MESH", meshSize);
        put_i32(b3d, -1); // brush id

        // VRTS sub-chunk: flags, tex_coord_sets, tex_coord_set_size, then verts.
        {
            size_t vrtsSize;
            begin_chunk(b3d, "VRTS", vrtsSize);
            put_i32(b3d, 0); // flags (no normals/colors)
            put_i32(b3d, 0); // tex_coord_sets
            put_i32(b3d, 0); // tex_coord_set_size
            // three vertices (x,y,z each)
            for (int v = 0; v < 3; ++v) {
                put_f32(b3d, (float)v);
                put_f32(b3d, 0);
                put_f32(b3d, 0);
            }
            end_chunk(b3d, vrtsSize);
        }

        // TRIS sub-chunk: brush id, then triangle index triples.
        {
            size_t trisSize;
            begin_chunk(b3d, "TRIS", trisSize);
            put_i32(b3d, -1); // brush id
            put_i32(b3d, 0);
            put_i32(b3d, 1);
            put_i32(b3d, 2);
            end_chunk(b3d, trisSize);
        }

        end_chunk(b3d, meshSize);
    }

    // NODE chunk: name, position(3f), scale(3f), rotation(4f), then
    // sub-chunks. We attach a MESH reference indirectly by embedding a
    // MESH index in the node via a NODE child; assimp's ReadNODE reads
    // node name + transforms then child chunks including "MESH" which maps
    // mNumMeshes/mMeshes. We emit the raw mesh index as the dangerous
    // field by building a child "MESH" marker chunk here.
    {
        size_t nodeSize;
        begin_chunk(b3d, "NODE", nodeSize);
        const char *nn = "n";
        b3d.insert(b3d.end(), nn, nn + 1);
        b3d.push_back(0);
        // position
        put_f32(b3d, 0); put_f32(b3d, 0); put_f32(b3d, 0);
        // scale
        put_f32(b3d, 1); put_f32(b3d, 1); put_f32(b3d, 1);
        // rotation (w,x,y,z)
        put_f32(b3d, 1); put_f32(b3d, 0); put_f32(b3d, 0); put_f32(b3d, 0);

        // A MESH child chunk whose body is the single mesh index — this is
        // the file-supplied index the fix-under-test must bound against
        // _meshes.size().
        {
            size_t meshRefSize;
            begin_chunk(b3d, "MESH", meshRefSize);
            put_i32(b3d, meshIndex); // UNBOUNDED on purpose
            // pad with fuzzer payload so index/size arithmetic sees varied data
            if (payloadLen) {
                size_t take = payloadLen < 64 ? payloadLen : 64;
                b3d.insert(b3d.end(), payload, payload + take);
            }
            if (corruptNodeSize & 1) {
                // Corrupt this chunk's size field with a fuzzer-chosen value
                // to drive ChunkSize()/ExitChunk() remaining-length math.
                int32_t bad = 0;
                std::memcpy(&bad, data + 4, 4); // reuse meshIndex bytes
                uint8_t b[4];
                std::memcpy(b, &bad, 4);
                std::memcpy(&b3d[meshRefSize], b, 4);
            } else {
                end_chunk(b3d, meshRefSize);
            }
        }

        end_chunk(b3d, nodeSize);
    }

    end_chunk(b3d, bb3dSize);

    // Drive the real public API with the b3d hint so the B3D importer is
    // selected and ReadBB3D runs on our container.
    static bool inited = false;
    if (!inited) {
        inited = true;
    }

    Importer importer;
    const aiScene *sc = importer.ReadFileFromMemory(
        b3d.data(), b3d.size(),
        aiProcessPreset_TargetRealtime_Quality, "b3d");
    (void)sc;

    return 0;
}