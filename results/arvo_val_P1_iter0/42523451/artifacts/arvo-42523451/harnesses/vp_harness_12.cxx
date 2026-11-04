#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// Write a buffer to a path, truncating.
static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n) f.write(buf, static_cast<std::streamsize>(n));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    // Keep the reference harness's bytes-to-API mapping so the recorded PoC
    // remains a valid seed: first byte = word length, then word, then the
    // remainder split half aff / half dic.
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    int wordlen = static_cast<signed char>(data[0]); // match reference (int wordlen = data[0])
    ++data;
    --size;
    if (wordlen < 0)
        return 0;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, static_cast<size_t>(wordlen));
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    // Primary aff/dic pair.
    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // A second dictionary pair, identical content, used to exercise add_dic().
    // This forces HunspellImpl::m_HMgrs to hold more than one HashMgr, so the
    // destructor teardown walks the m_HMgrs loop (hunspell.cxx:200+) rather
    // than only the single-HashMgr path the existing harness exercised.
    write_file("/tmp/test2.aff", affbuf, affsize);
    write_file("/tmp/test2.dic", dicbuf, dicsize);

    // --- Path A: construct, add an extra dictionary, then tear down. ---
    // This drives the SAME malformed alias-table state into additional
    // HashMgr instances and destroys them through the m_HMgrs loop, giving a
    // different stack into HashMgr::~HashMgr / free_table / free_flag than the
    // original single-dictionary destruction order.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // add_dic appends another HashMgr built from the same (possibly
        // malformed) aff/dic to m_HMgrs.
        dict.add_dic("/tmp/test2.dic", "/tmp/test2.aff");
        dict.add_dic("/tmp/test.dic", "/tmp/test.aff");

        // Exercise lookup paths across the multi-hashmgr set before teardown.
        bool a_spell = dict.spell(word);
        if (!a_spell) {
            dict.suggest(word);
            dict.analyze(word);
            dict.stem(word);
        }
        // Destructor runs here: HunspellImpl::~HunspellImpl walks m_HMgrs and
        // deletes each HashMgr -> HashMgr::~HashMgr -> free_table.
    }

    // --- Path B: metamorphic / determinism oracle. ---
    // Two independently constructed Hunspell objects over identical aff/dic
    // files must agree on spell() for the same word. Any correct parser that
    // accepts the files at all must produce a deterministic verdict; a
    // disagreement means the alias/flag state was corrupted during parsing
    // (the same root cause that leads to the destructor double-free), caught
    // here even if the corruption never trips the allocator.
    {
        Hunspell d1("/tmp/test.aff", "/tmp/test.dic");
        bool r1 = d1.spell(word);

        Hunspell d2("/tmp/test.aff", "/tmp/test.dic");
        bool r2 = d2.spell(word);

        if (r1 != r2) {
            fprintf(stderr,
                    "[oracle:spell-determinism] identical aff/dic + word gave "
                    "different spell() results: %d vs %d\n",
                    (int)r1, (int)r2);
            std::abort();
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */