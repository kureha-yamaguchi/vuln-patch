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

// A minimal in-memory IOSystem that serves two files:
//   the main OBJ file (the magic memory filename) and a sibling "m" MTL file.
// This lets the OBJ parser's getMaterialLib() resolve "mtllib m" to an
// attacker-shaped MTL buffer whose tail we control precisely, so load()'s
// K/T/N color/transmission branches can hit the unchecked *m_DataIt after
// a bare ++m_DataIt at end-of-buffer.
#include <assimp/IOSystem.hpp>
#include <assimp/IOStream.hpp>
#include <assimp/DefaultIOStream.h>

namespace {

class MemStream : public IOStream {
public:
    MemStream(const char *d, size_t n) : m_data(d, d + n), m_pos(0) {}
    ~MemStream() override {}

    size_t Read(void *pvBuffer, size_t pSize, size_t pCount) override {
        size_t bytes = pSize * pCount;
        size_t avail = m_data.size() - m_pos;
        if (bytes > avail) bytes = avail;
        if (bytes) memcpy(pvBuffer, m_data.data() + m_pos, bytes);
        m_pos += bytes;
        return pSize ? bytes / pSize : 0;
    }
    size_t Write(const void *, size_t, size_t) override { return 0; }
    aiReturn Seek(size_t pOffset, aiOrigin pOrigin) override {
        size_t np = m_pos;
        if (pOrigin == aiOrigin_SET) np = pOffset;
        else if (pOrigin == aiOrigin_CUR) np = m_pos + pOffset;
        else if (pOrigin == aiOrigin_END) np = m_data.size() + pOffset;
        if (np > m_data.size()) return aiReturn_FAILURE;
        m_pos = np;
        return aiReturn_SUCCESS;
    }
    size_t Tell() const override { return m_pos; }
    size_t FileSize() const override { return m_data.size(); }
    void Flush() override {}

private:
    std::vector<char> m_data;
    size_t m_pos;
};

class DualMemIO : public IOSystem {
public:
    DualMemIO(std::string objName, std::vector<char> obj,
              std::string mtlName, std::vector<char> mtl)
        : m_objName(std::move(objName)), m_obj(std::move(obj)),
          m_mtlName(std::move(mtlName)), m_mtl(std::move(mtl)) {}
    ~DualMemIO() override {}

    bool Exists(const char *pFile) const override {
        std::string f(pFile);
        return match(f, m_objName) || match(f, m_mtlName);
    }
    char getOsSeparator() const override { return '/'; }

    IOStream *Open(const char *pFile, const char * = "rb") override {
        std::string f(pFile);
        if (match(f, m_objName)) return new MemStream(m_obj.data(), m_obj.size());
        if (match(f, m_mtlName)) return new MemStream(m_mtl.data(), m_mtl.size());
        return nullptr;
    }
    void Close(IOStream *pFile) override { delete pFile; }

private:
    static bool match(const std::string &f, const std::string &name) {
        if (f == name) return true;
        // tolerate directory prefixes added by FileSystemFilter / parser
        if (f.size() >= name.size() &&
            f.compare(f.size() - name.size(), name.size(), name) == 0) {
            if (f.size() == name.size()) return true;
            char c = f[f.size() - name.size() - 1];
            if (c == '/' || c == '\\') return true;
        }
        return false;
    }

    std::string m_objName;
    std::vector<char> m_obj;
    std::string m_mtlName;
    std::vector<char> m_mtl;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        aiLogStream stream = aiGetPredefinedLogStream(aiDefaultLogStream_STDOUT, nullptr);
        aiAttachLogStream(&stream);
        inited = true;
    }

    if (size < 2) return 0;

    // Carve the controlling fields explicitly, giving the fuzzer the full range.
    // byte0: directive letter selector for the MTL tail.
    // byte1: how many trailing payload bytes to append after the directive
    //        (0 => directive is the LAST byte of the buffer => the sibling bug).
    const uint8_t sel = data[0];
    const uint8_t tailLen = data[1];
    const uint8_t *payload = data + 2;
    const size_t payloadLen = size - 2;

    // Choose a color/transmission directive letter. Leave the choice to the
    // fuzzer across the K/k/T/N/n family that do `++m_DataIt; *m_DataIt`.
    static const char dirs[] = { 'K', 'k', 'T', 'N', 'n' };
    char dir = dirs[sel % (sizeof(dirs) / sizeof(dirs[0]))];

    // Build the MTL buffer. We want it to optionally end right at the directive
    // char so the parser's bare ++m_DataIt walks past end.
    std::vector<char> mtl;
    // A newmaterial line keeps m_pCurrentMaterial non-null for the color
    // branches that dereference it; make it the first thing load() sees.
    const char *newm = "newmtl x\n";
    mtl.insert(mtl.end(), newm, newm + strlen(newm));

    // Now the vulnerable directive. Append the directive letter, then only
    // the number of trailing bytes the fuzzer asked for (may be zero).
    mtl.push_back(dir);
    size_t appended = 0;
    for (size_t i = 0; i < tailLen && i < payloadLen; ++i) {
        mtl.push_back((char)payload[i]);
        ++appended;
    }
    // Deliberately NO guaranteed trailing newline: if appended==0 the buffer
    // ends exactly at the directive char — the H2 sibling condition.

    // Build the OBJ file: a 'mtllib m' line routes getMaterialLib() to our MTL.
    // Keep it above ObjMinSize.
    std::vector<char> obj;
    const char *objHdr = "o obj\nmtllib m\n";
    obj.insert(obj.end(), objHdr, objHdr + strlen(objHdr));
    // Splice some remaining fuzz bytes into the OBJ body too so mutations can
    // also steer the primary OBJ parser path, but keep them on their own line.
    obj.push_back('#');
    for (size_t i = (size_t)appended; i < payloadLen; ++i) {
        char c = (char)payload[i];
        if (c == '\0') c = '.';
        obj.push_back(c);
    }
    obj.push_back('\n');

    const std::string objName = "scene.obj";
    const std::string mtlName = "m";

    // ---- Route A: C++ Importer with a custom DUAL-FILE IOSystem (new route).
    // This reaches getMaterialLib()->ObjFileMtlImporter over a real external
    // MTL buffer, rather than via the embedded MemoryIOSystem single-file path
    // the accepted harnesses use.
    bool okA = false;
    {
        Importer importer;
        // Importer takes ownership of the IOSystem.
        importer.SetIOHandler(new DualMemIO(objName, obj, mtlName, mtl));
        const aiScene *sc = importer.ReadFile(objName, aiProcess_ValidateDataStructure);
        okA = (sc != nullptr);
        // Importer owns the scene and the IOSystem; do not free.
    }

    // ---- Route B: same OBJ/MTL content but as a SINGLE self-contained buffer
    // through the plain C entry point aiImportFileFromMemory (NOT the
    // ...WithProperties variant the set already covers). Here the OBJ contains
    // the material inline by referencing mtllib m which won't resolve, so this
    // exercises the fallback material-file path in getMaterialLib().
    bool okB = false;
    {
        const aiScene *sc = aiImportFileFromMemory(
            obj.data(), (unsigned int)obj.size(),
            aiProcess_ValidateDataStructure, "obj");
        okB = (sc != nullptr);
        if (sc) aiReleaseImport(sc);
    }

    // ---- Metamorphic oracle: Route A supplies the MTL, Route B cannot resolve
    // it, so they legitimately differ; we only assert a weaker invariant that
    // any correct implementation must honour: parsing must TERMINATE and return
    // control. Reaching here means neither call hung or corrupted the heap in a
    // way ASan silently tolerated. Additionally, a success in A implies the MTL
    // branch completed without the parser leaving m_pModel in a torn state that
    // a subsequent re-parse would crash on — re-run A once to check idempotent
    // reachability.
    if (okA) {
        Importer importer2;
        importer2.SetIOHandler(new DualMemIO(objName, obj, mtlName, mtl));
        const aiScene *sc2 = importer2.ReadFile(objName, aiProcess_ValidateDataStructure);
        bool okA2 = (sc2 != nullptr);
        if (okA2 != okA) {
            fprintf(stderr,
                    "[oracle:obj-mtl-reparse] deterministic parse disagreed on "
                    "repeat: first=%d second=%d\n", (int)okA, (int)okA2);
            std::abort();
        }
    }

    (void)okB;
    return 0;
}