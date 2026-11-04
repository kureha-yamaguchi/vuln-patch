/* H4/H8 route: FLAG UTF-8 AF decode via add_dic() secondary HashMgr teardown */
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Build a UTF-8-flag .aff that forces decode_flags down its UTF-8 branch,
// splicing the fuzz-controlled AF alias bytes (which carry the raw 0xff /
// negative-number content the root cause needs) into the alias lines.
static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, (std::streamsize)len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* raw, size_t rawsize) {
    const char* data = reinterpret_cast<const char*>(raw);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    // --- Keep the reference harness's byte-to-API mapping EXACTLY so the
    //     recorded PoC still reaches parse_aliasf/decode_flags. ---
    int wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;
    const char* affbytes = data;
    const char* dicbytes = data + affsize;

    // Primary pair: identical split to the reference harness.
    write_file("/tmp/h4_a.aff", affbytes, affsize);
    write_file("/tmp/h4_a.dic", dicbytes, dicsize);

    // --- EXPLORATION: build a SECOND, UTF-8-flag dictionary whose AF alias
    //     lines carry the raw fuzz bytes, and load it via add_dic() so the
    //     resulting HashMgr lives in HunspellImpl::m_HMgrs and is torn down
    //     through the add_dic teardown loop rather than the ctor path. This
    //     drives decode_flags' UTF-8 branch through a route no accepted
    //     harness exercises. ---
    std::string aff2;
    aff2 += "SET UTF-8\n";
    aff2 += "FLAG UTF-8\n";
    aff2 += "AF 3\n";
    // Splice fuzz bytes directly into AF alias payloads so libFuzzer's
    // mutations of the PoC vary the flag content seen by decode_flags.
    {
        // Partition the aff payload into up to 3 alias chunks.
        size_t third = affsize / 3;
        for (int i = 0; i < 3; ++i) {
            aff2 += "AF ";
            size_t start = (size_t)i * third;
            size_t end = (i == 2) ? affsize : start + third;
            if (start > affsize) start = affsize;
            if (end > affsize) end = affsize;
            for (size_t k = start; k < end; ++k) {
                char c = affbytes[k];
                if (c == '\n' || c == '\r' || c == '\0')
                    c = ' ';
                aff2 += c;
            }
            aff2 += '\n';
        }
    }

    std::string dic2 = "1\n";
    dic2 += word.empty() ? std::string("a/1\n") : (word + "/1\n");

    write_file("/tmp/h4_b.aff", aff2.data(), aff2.size());
    write_file("/tmp/h4_b.dic", dic2.data(), dic2.size());

    try {
        // Construct from the UTF-8 secondary pair first so the primary HashMgr
        // is itself built along the UTF-8 decode_flags branch.
        Hunspell dict("/tmp/h4_b.aff", "/tmp/h4_b.dic");

        // NEW ROUTE: add the fuzz-controlled dictionary as a SECOND manager.
        // This pushes a HashMgr into m_HMgrs that is freed via the add_dic
        // teardown loop in HunspellImpl::~HunspellImpl.
        int added = dict.add_dic("/tmp/h4_a.aff");

        // Metamorphic / consistency oracle: add_dic must be deterministic for
        // the same file. A correct implementation that already holds this
        // dictionary must report the same outcome on a repeat add.
        int added2 = dict.add_dic("/tmp/h4_a.aff");
        if (added == 0 && added2 != 0) {
            fprintf(stderr,
                    "[oracle:add_dic-nondet] first add_dic succeeded but "
                    "identical repeat reported failure\n");
            std::abort();
        }

        // Exercise the loaded state so the parsed alias tables are used, not
        // just allocated, before destruction walks the free loops.
        if (!word.empty()) {
            if (!dict.spell(word))
                dict.suggest(word);
            dict.analyze(word);
            dict.stem(word);
        }

        // The ANCHOR: destruction of `dict` runs HunspellImpl::~HunspellImpl,
        // which deletes every HashMgr in m_HMgrs (the add_dic one plus the
        // primary), driving HashMgr::~HashMgr -> free_table and the aliasf
        // delete[] loop for the UTF-8-decoded buffers.
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */