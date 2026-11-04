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

// H6: drive Assimp::ObjFileParser::parseFile directly through the OBJ main
// parser (not the MTL dialect). The root cause is the top-level switch doing a
// bare `++m_DataIt` after matching a directive char ('v', 'u', ...) and then
// dereferencing `*m_DataIt` without checking against buffer.end(). A data line
// that is just the directive char can walk past the end.
//
// Route novelty vs. accepted harnesses:
//   - uses a hint "obj" (reference harness + existing targets pass nullptr hint)
//   - builds a pure-OBJ body with lone-directive truncated lines so the crash,
//     if any, enters via parseFile's own switch / getVector3 / getNameNoSpace,
//     NOT via getMaterialLib -> ObjFileMtlImporter.
//
// The fuzzer owns the directive char and the trailing bytes: we splice the
// fuzz payload directly into the OBJ body so mutations explore each case of the
// parseFile switch and various truncations.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Attach a log stream once (mirrors reference harness setup, kept cheap).
    static bool initialized = false;
    if (!initialized) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
        aiAttachLogStream(&stream);
        initialized = true;
    }

    // Need a little room; ObjMinSize gate is small but require a few bytes.
    if (size < 1) {
        return 0;
    }

    // Carve a directive selector from the first byte so the fuzzer can steer
    // which parseFile switch arm the lone-directive line targets. We do NOT
    // clamp it to a "safe" value -- the whole range is handed through.
    uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    // Build an OBJ buffer in-memory. We deliberately emit lines that consist of
    // a bare directive character so the top-level switch does ++m_DataIt then
    // dereferences at/after end. The fuzzed payload is spliced in verbatim as
    // additional OBJ content so mutations explore the surrounding parse state.
    //
    // Keep the container pure OBJ: no "mtllib" so we avoid re-entering the
    // already-covered MTL route. The directive char is fuzzer-controlled.

    // Map low 4 bits to a parseFile directive character set.
    static const char kDirectives[] = {
        'v', 'u', 'm', 'g', 's', 'o', 'f', 'l', 'p', '#', 'n', 't',
        'v', 'u', 'g', 's'
    };
    char directive = kDirectives[sel & 0x0F];

    std::string obj;
    obj.reserve(payload_len + 32);

    // First line: a lone directive char with NO following byte on its own data
    // line. getNextDataLine produces a buffer whose only content is this char,
    // so `++m_DataIt` then `*m_DataIt` reads past buffer.end().
    obj.push_back(directive);
    obj.push_back('\n');

    // Second line: directive char followed immediately by the fuzz payload,
    // letting the fuzzer craft truncated vertex / usemtl / group lines
    // (e.g. "v" + space + partial numbers feeding getVector3 / copyNextWord).
    obj.push_back(directive);
    if (payload_len > 0) {
        obj.append(reinterpret_cast<const char *>(payload), payload_len);
    }

    // Ensure the file is at least ObjMinSize-ish so InternReadFile doesn't
    // bail with "too small" before parseFile runs.
    while (obj.size() < 16) {
        obj.push_back('\n');
        obj.push_back(directive);
    }

    Importer importer;
    // Hint "obj" forces the OBJ importer path explicitly (new route: existing
    // targets pass a null hint and rely on content detection).
    const aiScene *sc = importer.ReadFileFromMemory(
        obj.data(), obj.size(),
        aiProcessPreset_TargetRealtime_Quality, "obj");

    (void)sc;

    return 0;
}