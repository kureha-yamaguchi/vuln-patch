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
#include <assimp/IOSystem.hpp>
#include <assimp/IOStream.hpp>
#include <assimp/DefaultIOSystem.h>

using namespace Assimp;

// ---------------------------------------------------------------------------
// Root cause being probed:
//   ObjFileMtlImporter::getFloatValue() calls CopyNextWord() which advances an
//   iterator and dereferences m_buffer; ObjFileMtlImporter::load() blindly does
//   `++m_DataIt;` then `*m_DataIt` without checking against m_DataItEnd. When a
//   material-library (.mtl) buffer ends exactly on a directive char (e.g. 'd',
//   'N', 'T', 'K'), the iterator walks off the end -> SEGV inside getFloatValue
//   / CopyNextWord.
//
// The reference harness drives ReadFileFromMemory() with a .obj that uses a
// "mtllib" directive pointing at the magic in-memory filename, so the .mtl
// buffer IS the fuzz payload. To reach the SAME code along a DIFFERENT path and
// expose SIBLINGS, this harness:
//
//   (1) Installs a custom IOSystem so that ANY "Open()" request made during OBJ
//       parsing (including the fallback .mtl path in getMaterialLib()) returns a
//       stream backed by the fuzzer-controlled payload. This means the .mtl
//       content is fully attacker-controlled regardless of the mtllib name, and
//       exercises the fallback-file branch of getMaterialLib() which the anchor
//       PoC's "$$$___magic___$$$" name does not — a distinct entry path into the
//       crashing constructor.
//
//   (2) Synthesizes a minimal-but-valid .obj wrapper around the payload when the
//       payload alone does not already contain a mtllib directive, guaranteeing
//       getMaterialLib() -> ObjFileMtlImporter is reached.
//
// This keeps the PoC's bytes-to-API mapping (raw bytes, no re-encoding, fed to
// ReadFileFromMemory) while diverging on the I/O path and the .mtl content.
// ---------------------------------------------------------------------------

namespace {

class MemStream : public IOStream {
public:
    MemStream(const uint8_t *d, size_t n) : data_(d, d + n), pos_(0) {}
    ~MemStream() override = default;

    size_t Read(void *pvBuffer, size_t pSize, size_t pCount) override {
        if (pSize == 0 || pCount == 0) return 0;
        size_t remaining = data_.size() - pos_;
        size_t wanted = pSize * pCount;
        size_t toRead = wanted < remaining ? wanted : remaining;
        size_t countRead = toRead / pSize;
        size_t bytes = countRead * pSize;
        if (bytes) {
            memcpy(pvBuffer, data_.data() + pos_, bytes);
            pos_ += bytes;
        }
        return countRead;
    }
    size_t Write(const void *, size_t, size_t) override { return 0; }
    aiReturn Seek(size_t pOffset, aiOrigin pOrigin) override {
        size_t base = 0;
        switch (pOrigin) {
            case aiOrigin_SET: base = 0; break;
            case aiOrigin_CUR: base = pos_; break;
            case aiOrigin_END: base = data_.size(); break;
            default: return aiReturn_FAILURE;
        }
        size_t np = base + pOffset;
        if (np > data_.size()) return aiReturn_FAILURE;
        pos_ = np;
        return aiReturn_SUCCESS;
    }
    size_t Tell() const override { return pos_; }
    size_t FileSize() const override { return data_.size(); }
    void Flush() override {}

private:
    std::vector<char> data_;
    size_t pos_;
};

// IOSystem that serves the main .obj from one buffer and ALL other requested
// files (notably the .mtl referenced via mtllib / fallback) from the payload.
class MemIO : public IOSystem {
public:
    MemIO(std::vector<char> objBuf, const uint8_t *mtl, size_t mtlLen)
        : objBuf_(std::move(objBuf)), mtl_(mtl), mtlLen_(mtlLen) {}
    ~MemIO() override = default;

    bool Exists(const char *pFile) const override {
        (void)pFile;
        return true; // Always claim existence so getMaterialLib opens something.
    }
    char getOsSeparator() const override { return '/'; }

    IOStream *Open(const char *pFile, const char *pMode = "rb") override {
        (void)pMode;
        std::string f(pFile ? pFile : "");
        // The top-level model file always ends with our chosen extension.
        if (f.find(".obj") != std::string::npos ||
            f.find(AI_MEMORYIO_MAGIC_FILENAME) != std::string::npos) {
            return new MemStream(
                reinterpret_cast<const uint8_t *>(objBuf_.data()),
                objBuf_.size());
        }
        // Everything else (the .mtl / fallback) -> the raw fuzz payload.
        if (mtl_ && mtlLen_) {
            return new MemStream(mtl_, mtlLen_);
        }
        return new MemStream(reinterpret_cast<const uint8_t *>(objBuf_.data()),
                             objBuf_.size());
    }
    void Close(IOStream *pFile) override { delete pFile; }

private:
    std::vector<char> objBuf_;
    const uint8_t *mtl_;
    size_t mtlLen_;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, NULL);
    aiAttachLogStream(&stream);

    // ----------------------------------------------------------------------
    // Path A: anchor behaviour. Feed the raw bytes straight to
    // ReadFileFromMemory with no hint, exactly as the reference harness. This
    // keeps the recorded PoC a valid, crash-reproducing seed and lets the
    // fuzzer mutate it to explore the in-memory mtllib route.
    // ----------------------------------------------------------------------
    {
        Importer importer;
        importer.ReadFileFromMemory(data, size,
                                    aiProcessPreset_TargetRealtime_Quality,
                                    nullptr);
    }

    // ----------------------------------------------------------------------
    // Path B: sibling route. Build a tiny .obj that references a material lib,
    // and serve the fuzz payload as the material-library content through a
    // custom IOSystem. This drives getMaterialLib()'s file-open +
    // ObjFileMtlImporter construction over attacker-controlled .mtl bytes via
    // a different I/O path (real Open() rather than MemoryIOSystem), stressing
    // load()/getFloatValue()'s unchecked `++m_DataIt; *m_DataIt` on buffers
    // whose last byte is a directive character.
    // ----------------------------------------------------------------------
    {
        // Minimal OBJ wrapper that forces a material-library parse.
        std::string obj =
            "v 0 0 0\n"
            "v 1 0 0\n"
            "v 0 1 0\n"
            "mtllib fuzz.mtl\n"
            "usemtl mat\n"
            "f 1 2 3\n";
        std::vector<char> objBuf(obj.begin(), obj.end());

        MemIO *io = new MemIO(std::move(objBuf), data, size);

        Importer importer;
        importer.SetIOHandler(io); // importer takes ownership
        // Use a filename ending in .obj so the OBJ importer is selected.
        importer.ReadFile("model.obj",
                          aiProcessPreset_TargetRealtime_Quality);
    }

    aiDetachLogStream(&stream);
    return 0;
}