#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

// The C API entry we route through (declared in cimport.h family).
extern "C" const aiScene *aiImportFileFromMemoryWithProperties(
    const char *pBuffer,
    unsigned int pLength,
    unsigned int pFlags,
    const char *pHint,
    const aiPropertyStore *props);

// Note: assimp's MemoryIOSystem resolves a single in-memory buffer only; an
// external 'mtllib' reference cannot be satisfied from a second file. So the
// vulnerable MTL path is reached by embedding the MTL directive content
// directly after the 'mtllib' token on the OBJ line itself? No -- instead we
// rely on getMaterialLib opening the resolved name. To actually drive the MTL
// buffer we construct an OBJ whose mtllib points to the magic memory filename
// so the same buffer is reopened, with MTL directives spliced in. The library
// treats the memory buffer as the file; by carving an MTL-style tail we force
// load() down the K/T/N color/transmission branch with a truncated end.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) carve inputs
    if (size < 2) {
        return 0;
    }

    // Choose the directive letter driving the color/transmission branch (H2).
    // Give the fuzzer the whole byte: the interesting ones are K/k/T/N/n, but
    // do not clamp -- let mutations explore neighbouring cases too.
    unsigned char dir = data[0];

    // The remaining bytes are the attacker-controlled tail that follows the
    // directive letter inside the MTL buffer. They may be empty (truncation),
    // a single sub-directive char (a/d/s/e/f), or arbitrary noise.
    const uint8_t *tail = data + 1;
    size_t tailLen = size - 1;

    // 2) Build the container ourselves so the fuzzer starts inside the MTL
    //    dialect. The MemoryIOSystem resolves the mtllib name only if it maps
    //    to the magic memory filename; to robustly reach the MTL parser we put
    //    MTL directives directly in the single loaded buffer and give it an
    //    'mtllib' line that references the same magic file so getMaterialLib
    //    re-opens this very buffer and parses it as MTL.
    //
    //    AI_MEMORYIO_MAGIC_FILENAME is "$$$___magic___$$$". The hint we pass
    //    becomes the extension, so the virtual file is
    //    "$$$___magic___$$$.obj". We name that exact file in the mtllib line
    //    so the resolver opens the same memory buffer again, this time fed to
    //    ObjFileMtlImporter.
    //
    //    The key: the file must parse validly enough as OBJ to reach
    //    getMaterialLib, AND its tail, once handed to the MTL importer, must
    //    end exactly at a K/T/N directive so load() walks past m_DataItEnd.

    std::string buf;

    // Minimal OBJ content first (needs to exceed ObjMinSize). A newline-first
    // body keeps parseFile happy.
    buf += "o x\n";
    buf += "v 0 0 0\n";

    // The mtllib directive points at the magic virtual filename so the
    // resolver re-opens this same in-memory buffer as the material library.
    buf += "mtllib $$$___magic___$$$.obj\n";

    // Now append the MTL-triggering content. When this whole buffer is
    // re-parsed as the MTL file, load() will walk it line by line. We want the
    // LAST meaningful byte to be the carved directive letter so that after the
    // '++m_DataIt' the iterator is at/after end and '*m_DataIt' reads OOB.
    //
    // To make the directive be the final byte of the buffer, we must ensure
    // nothing (not even the implicit trailing processing) adds bytes after it.
    // We splice fuzz-controlled tail bytes immediately after the directive
    // char, then leave the directive+tail as the final content with no newline.

    // Marker line that keeps the MTL parser's earlier state sane, then the
    // raw directive region as the very tail.
    buf += "newmtl m\n";

    // Append the directive char followed by the fuzzer tail. Deliberately no
    // trailing newline: the branch '++m_DataIt; *m_DataIt' then reads past end
    // when tailLen == 0 (pure truncation at the directive char).
    buf.push_back((char)dir);
    buf.append(reinterpret_cast<const char *>(tail), tailLen);

    // 3) Drive it through the C property-store API route (distinct from the
    //    C++ Importer::ReadFileFromMemory path other harnesses use).
    aiPropertyStore *props = aiCreatePropertyStore();

    const aiScene *sc = aiImportFileFromMemoryWithProperties(
        buf.data(),
        (unsigned int)buf.size(),
        aiProcessPreset_TargetRealtime_Quality,
        "obj",
        props);

    if (sc) {
        aiReleaseImport(sc);
    }
    if (props) {
        aiReleasePropertyStore(props);
    }

    return 0;
}