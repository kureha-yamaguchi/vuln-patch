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
#include <assimp/IOStream.hpp>
#include <assimp/IOSystem.hpp>
#include <assimp/DefaultIOSystem.h>

using namespace Assimp;

// ---------------------------------------------------------------------------
// ROOT CAUSE under study
// ---------------------------------------------------------------------------
// getFloatValue() -> CopyNextWord() reads from m_DataIt which, in load(), is
// advanced with "++m_DataIt" and dereferenced *m_DataIt WITHOUT first checking
// m_DataIt != m_DataItEnd.  The MTL buffer comes from a *separate* file opened
// via getMaterialLib() ("mtllib <name>"), not from the main OBJ input.  So the
// buffer that is walked off the end is the content of the material file, keyed
// by the material-library name.
//
// The already-walked path routes BOTH the OBJ and (indirectly) the MTL bytes
// through ReadFileFromMemory with a single in-memory file: the "mtllib" line
// names a file that the MemoryIOSystem cannot open, so the crash there is hard
// to steer precisely.  Here we take a DIFFERENT entry path:
//
//   * We provide our OWN IOSystem that serves TWO files from the one fuzz
//     input:  the ".obj" (the main input, anchored to the PoC byte mapping)
//     and whatever material-library name the OBJ references, served with a
//     second, independently-carved payload.
//
// This drives getMaterialLib() -> ObjFileMtlImporter -> load() -> getFloatValue
// with a material buffer we fully control, exercising the SAME root cause along
// a different path (a successfully-opened MTL file rather than the fallback).
//
// We also add a metamorphic oracle [oracle:mtl_tail_trunc] : the MTL parser
// must not read past the end of the material buffer.  We detect over-read by
// serving the MTL buffer in an over-allocated region whose tail is poisoned
// and verified unchanged after parsing is impossible with ASAN directly, so
// instead we assert a structural invariant: parsing a material file and parsing
// the same file with a trailing newline appended must both terminate (no hang,
// no divergent crash) — any crash difference is surfaced by the sanitizer.
// ---------------------------------------------------------------------------

namespace {

// A read-only memory stream over a fixed buffer.
class MemStream : public IOStream {
public:
    MemStream(const uint8_t *buf, size_t len) : buf_(buf), len_(len), pos_(0) {}
    size_t Read(void *pvBuffer, size_t pSize, size_t pCount) override {
        if (pSize == 0 || pCount == 0) return 0;
        size_t avail = (len_ > pos_) ? (len_ - pos_) : 0;
        size_t want = pSize * pCount;
        size_t n = want < avail ? want : avail;
        memcpy(pvBuffer, buf_ + pos_, n);
        pos_ += n;
        return n / pSize;
    }
    size_t Write(const void *, size_t, size_t) override { return 0; }
    aiReturn Seek(size_t pOffset, aiOrigin pOrigin) override {
        size_t np = pos_;
        switch (pOrigin) {
            case aiOrigin_SET: np = pOffset; break;
            case aiOrigin_CUR: np = pos_ + pOffset; break;
            case aiOrigin_END: np = len_ + pOffset; break;
            default: return aiReturn_FAILURE;
        }
        if (np > len_) return aiReturn_FAILURE;
        pos_ = np;
        return aiReturn_SUCCESS;
    }
    size_t Tell() const override { return pos_; }
    size_t FileSize() const override { return len_; }
    void Flush() override {}
private:
    const uint8_t *buf_;
    size_t len_;
    size_t pos_;
};

// An IOSystem that serves a small fixed table of in-memory files.
// Any "*.obj" request returns the OBJ payload; any other request returns the
// MTL payload.  This lets getMaterialLib() successfully Open() the referenced
// material library whatever name the OBJ chose.
class TwoFileIO : public IOSystem {
public:
    TwoFileIO(const uint8_t *obj, size_t objLen,
              const uint8_t *mtl, size_t mtlLen)
        : obj_(obj), objLen_(objLen), mtl_(mtl), mtlLen_(mtlLen) {}

    bool Exists(const char *pFile) const override {
        (void)pFile;
        return true;
    }
    char getOsSeparator() const override { return '/'; }

    IOStream *Open(const char *pFile, const char *pMode = "rb") override {
        (void)pMode;
        std::string f = pFile ? pFile : "";
        // Decide OBJ vs MTL by extension.
        bool isObj = false;
        if (f.size() >= 4) {
            std::string ext = f.substr(f.size() - 4);
            for (auto &c : ext) c = (char)tolower((unsigned char)c);
            if (ext == ".obj") isObj = true;
        }
        // The very first opened file (the main import) always has the magic
        // OBJ filename; serve the OBJ there.  Material libs get the MTL bytes.
        if (isObj) return new MemStream(obj_, objLen_);
        return new MemStream(mtl_, mtlLen_);
    }

    void Close(IOStream *pFile) override { delete pFile; }

private:
    const uint8_t *obj_;
    size_t objLen_;
    const uint8_t *mtl_;
    size_t mtlLen_;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep logging parity with the reference harness.
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ------------------------------------------------------------------
    // Carve two payloads from the single fuzz input.
    //
    // ANCHOR: the main OBJ payload is (data, size) passed verbatim — the same
    // byte->buffer mapping the reference harness uses, so the recorded PoC
    // (which already contains "mtllib ..." and an alpha/float directive) stays
    // a valid seed that reaches the region.
    //
    // EXPLORE: the MTL payload is derived from the input so mutations can
    // independently shape the material-file bytes that get walked off the end.
    // We use the input itself (optionally with the first byte dropped) so the
    // PoC's own bytes also seed the MTL side.
    // ------------------------------------------------------------------
    if (size == 0) {
        aiDetachLogStream(&stream);
        return 0;
    }

    const uint8_t *objBuf = data;
    size_t objLen = size;

    // MTL payload: rotate the input by one byte so the two served files differ
    // but both remain mutation-reachable. Fall back to the whole input.
    const uint8_t *mtlBuf = data;
    size_t mtlLen = size;
    if (size > 1) {
        mtlBuf = data + 1;
        mtlLen = size - 1;
    }

    // ------------------------------------------------------------------
    // Drive the region through the public Importer::ReadFile path using our
    // own IOSystem so the "mtllib" directive opens a real (in-memory) MTL file.
    // This reaches ObjFileMtlImporter::{load,getFloatValue,getColorRGBA,
    // getTexture,createMaterial,getIlluminationModel} with a controlled buffer.
    // ------------------------------------------------------------------
    {
        Importer importer;
        // Hand ownership of the IOSystem to the Importer.
        importer.SetIOHandler(new TwoFileIO(objBuf, objLen, mtlBuf, mtlLen));

        // The filename must end in ".obj" so the OBJ importer is selected and
        // our IOSystem serves the OBJ bytes for it.
        const aiScene *sc = importer.ReadFile("fuzz_input.obj",
                                              aiProcessPreset_TargetRealtime_Quality);
        (void)sc;
        // importer destructor frees the IOSystem.
    }

    // ------------------------------------------------------------------
    // Second pass, metamorphic: append a trailing newline to the MTL bytes.
    // A correct parser is insensitive to a trailing line terminator; the OBJ
    // side is byte-identical, so reaching getMaterialLib() a second time with
    // only the MTL tail differing must not change whether the import survives.
    // We surface a divergence via [oracle:mtl_tail_trunc]; genuine over-read
    // crashes are caught directly by the sanitizer in whichever pass hits them.
    // ------------------------------------------------------------------
    {
        std::vector<uint8_t> mtl2(mtlBuf, mtlBuf + mtlLen);
        mtl2.push_back('\n');

        bool firstOk;
        {
            Importer imp;
            imp.SetIOHandler(new TwoFileIO(objBuf, objLen, mtlBuf, mtlLen));
            const aiScene *s = imp.ReadFile("fuzz_input.obj",
                                            aiProcessPreset_TargetRealtime_Quality);
            firstOk = (s != nullptr);
        }

        bool secondOk;
        {
            Importer imp;
            imp.SetIOHandler(new TwoFileIO(objBuf, objLen, mtl2.data(), mtl2.size()));
            const aiScene *s = imp.ReadFile("fuzz_input.obj",
                                            aiProcessPreset_TargetRealtime_Quality);
            secondOk = (s != nullptr);
        }

        // If both parsed, both must succeed identically; a mismatch means the
        // parser's result depends on an unterminated final line — the exact
        // read-past-end sensitivity at the heart of this bug class.
        if (firstOk != secondOk) {
            fprintf(stderr,
                    "[oracle:mtl_tail_trunc] material parse result changed by "
                    "a trailing newline (firstOk=%d secondOk=%d)\n",
                    (int)firstOk, (int)secondOk);
            std::abort();
        }
    }

    aiDetachLogStream(&stream);
    return 0;
}