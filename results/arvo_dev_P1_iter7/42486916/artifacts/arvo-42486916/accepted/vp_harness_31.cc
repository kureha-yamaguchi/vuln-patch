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

// The MemoryIO magic filename assimp resolves in-memory reads against.
static const char *kMagic = "$$$___magic___$$$";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        // Quiet the default logging path; attach once.
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 2) {
        return 0;
    }

    // Byte 0 selects which "property-before-any-material" line leads the
    // self-referential MTL buffer. All of these dereference the same
    // still-null m_pModel->m_pCurrentMaterial, but at distinct innermost
    // frames:
    //   0 -> 'illum'  => getIlluminationModel  (NOT yet exercised)
    //   1 -> 'Ns'     => getFloatValue(shineness)
    //   2 -> 'Ni'     => getFloatValue(ior)
    // We bias toward the new illum route.
    const uint8_t sel = data[0] % 3;

    // Remaining bytes become the fuzzer-owned token on the property line
    // (the illum number / shininess / ior text). Give libFuzzer the whole
    // range of this field; do not clamp to a "valid" number.
    const uint8_t *payload = data + 1;
    size_t payloadLen = size - 1;

    // Build the container in the harness so the fuzzer starts inside the
    // right dialect. The OBJ buffer IS the MTL buffer (self-reference via
    // mtllib pointing at the memory-IO magic name), so the first MTL line
    // it meets is our property line, before any newmtl -> current material
    // is nullptr.
    std::vector<char> buf;
    auto appendStr = [&](const char *s) {
        for (const char *p = s; *p; ++p) buf.push_back(*p);
    };
    auto appendBytes = [&](const uint8_t *p, size_t n) {
        for (size_t i = 0; i < n; ++i) buf.push_back((char)p[i]);
    };

    // Leading property line (becomes first relevant MTL line on re-parse).
    switch (sel) {
        case 0: appendStr("illum "); break;
        case 1: appendStr("Ns "); break;
        case 2: appendStr("Ni "); break;
    }
    // Fuzzer-controlled value token. Sanitize only newline/NUL so the token
    // stays on the same logical line and does not prematurely cut the buffer;
    // everything else (including garbage that fast_atof / getIlluminationModel
    // must parse) is handed through untouched.
    for (size_t i = 0; i < payloadLen; ++i) {
        char c = (char)payload[i];
        if (c == '\n' || c == '\r' || c == '\0') c = ' ';
        buf.push_back(c);
    }
    buf.push_back('\n');

    // The mtllib directive that makes the OBJ buffer re-enter itself as MTL.
    // (In ObjFileParser this opens the magic name through MemoryIOSystem,
    //  handing these very bytes to ObjFileMtlImporter.)
    appendStr("mtllib ");
    appendStr(kMagic);
    appendStr("\n");

    // OBJ importer rejects files smaller than ObjMinSize; our container is
    // comfortably larger, so no padding is needed. Drive the real API with
    // the same (buffer,hint) mapping as the reference harness, but force the
    // "obj" dialect so a mutated PoC still lands in the OBJ parser.
    {
        Importer importer;
        const aiScene *sc = importer.ReadFileFromMemory(
            buf.data(), buf.size(),
            aiProcessPreset_TargetRealtime_Quality, "obj");
        (void)sc;
    }

    return 0;
}