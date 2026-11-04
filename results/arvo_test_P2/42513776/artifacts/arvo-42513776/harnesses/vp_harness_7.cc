#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <assimp/cimport.h>
#include <assimp/Importer.hpp>
#include <assimp/scene.h>
#include <assimp/postprocess.h>

// Reach the MD5 region through a DIFFERENT public entry point than the
// reference harness: Importer::ReadFile(const std::string&, unsigned) via a
// custom in-memory IOSystem, forcing the ".md5mesh" extension so that
// InternReadFile -> LoadMD5MeshFile -> MD5Parser::ParseHeader is walked
// through BaseImporter::GetExtension / the extension-dispatch path.
// This also drives the md5anim sibling branch via SetPropertyInteger-less
// config, and exercises MemoryIOSystem + GetExtension which the generic
// ReadFileFromMemory magic-filename route does not.

#include <assimp/IOSystem.hpp>
#include <assimp/IOStream.hpp>

using namespace Assimp;

namespace {

// Minimal IOStream backed by a fixed buffer.
class MemStream : public IOStream {
public:
    MemStream(const uint8_t *buf, size_t len)
        : mBuf(buf), mLen(len), mPos(0) {}
    ~MemStream() override = default;

    size_t Read(void *pvBuffer, size_t pSize, size_t pCount) override {
        if (pSize == 0 || pCount == 0) return 0;
        size_t avail = (mLen - mPos) / pSize;
        size_t toRead = pCount < avail ? pCount : avail;
        size_t bytes = toRead * pSize;
        if (bytes) {
            memcpy(pvBuffer, mBuf + mPos, bytes);
            mPos += bytes;
        }
        return toRead;
    }
    size_t Write(const void *, size_t, size_t) override { return 0; }
    aiReturn Seek(size_t pOffset, aiOrigin pOrigin) override {
        size_t base = 0;
        if (pOrigin == aiOrigin_SET) base = 0;
        else if (pOrigin == aiOrigin_CUR) base = mPos;
        else if (pOrigin == aiOrigin_END) base = mLen;
        size_t np = base + pOffset;
        if (np > mLen) return aiReturn_FAILURE;
        mPos = np;
        return aiReturn_SUCCESS;
    }
    size_t Tell() const override { return mPos; }
    size_t FileSize() const override { return mLen; }
    void Flush() override {}

private:
    const uint8_t *mBuf;
    size_t mLen;
    size_t mPos;
};

// IOSystem that serves the same fuzzed payload for any file name that matches
// one of the MD5 part extensions, and reports absence otherwise.
class MemIOSystem : public IOSystem {
public:
    MemIOSystem(const uint8_t *buf, size_t len) : mBuf(buf), mLen(len) {}
    ~MemIOSystem() override = default;

    bool Exists(const char *pFile) const override {
        // Only the primary md5mesh file exists; md5anim/md5camera do not,
        // so the loader takes the mesh-only branch after ParseHeader.
        std::string f(pFile);
        return endsWith(f, "md5mesh");
    }

    char getOsSeparator() const override { return '/'; }

    IOStream *Open(const char *pFile, const char *pMode = "rb") override {
        (void)pMode;
        std::string f(pFile);
        if (endsWith(f, "md5mesh")) {
            return new MemStream(mBuf, mLen);
        }
        return nullptr;
    }

    void Close(IOStream *pFile) override { delete pFile; }

private:
    static bool endsWith(const std::string &s, const char *suf) {
        size_t n = strlen(suf);
        if (s.size() < n) return false;
        return s.compare(s.size() - n, n, suf) == 0;
    }

    const uint8_t *mBuf;
    size_t mLen;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
    aiAttachLogStream(&stream);

    {
        Importer importer;

        // Install our in-memory IOSystem; Importer takes ownership.
        importer.SetIOHandler(new MemIOSystem(data, size));

        // Drive the MD5 mesh route via the string-path ReadFile entry point.
        // The ".md5mesh" extension forces BaseImporter::GetExtension to select
        // the MD5 importer, which runs MD5Parser::ParseHeader over our bytes.
        const aiScene *sc = importer.ReadFile(
            std::string("fuzz.md5mesh"),
            aiProcessPreset_TargetRealtime_Quality);
        (void)sc;
    }

    aiDetachLogStream(&stream);
    return 0;
}