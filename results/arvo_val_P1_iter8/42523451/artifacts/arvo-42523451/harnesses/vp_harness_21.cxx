/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

// Write a buffer to a path, never leaving a dangling handle the library owns.
static void write_file(const char* path, const char* buf, size_t len) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, (std::streamsize)len);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_u, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_u);

    // ----- EXACT reference-harness byte-to-API mapping (keeps the PoC valid) -----
    int wordlen = data[0];
    const char* p = data + 1;
    size_t psize = size - 1;
    if (wordlen < 0)
        return 0;
    if ((size_t)wordlen > psize)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    psize -= wordlen;

    size_t affsize = psize / 2;
    const char* affbuf = p;
    size_t dicsize = psize - affsize;
    const char* dicbuf = p + affsize;

    // ---------- Primary path: anchor the recorded PoC exactly ----------
    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");
        if (!dict.spell(word))
            dict.suggest(word);
    } catch (...) {
        return 0;
    }

    // ---------- NEW ROUTE (H4): drive the SAME fuzz bytes through the
    //            FLAG UTF-8 branch of decode_flags, then also exercise
    //            add_dic (a public entry point not on the primary path). ----------
    //
    // We splice the fuzzer-controlled aff payload (which carries the raw
    // 0xff / negative-number bytes from the PoC) into AF alias lines of a
    // UTF-8 dialect .aff, forcing decode_flags down its UTF-8 allocation
    // branch with potentially invalid UTF-8 flag content.
    {
        std::string aff2;
        aff2.reserve(affsize + 64);
        aff2 += "SET UTF-8\n";
        aff2 += "FLAG UTF-8\n";
        aff2 += "AF 3\n";

        // Build three AF alias lines from the raw fuzz payload. Give the
        // fuzzer the whole byte range for the flag content (no clamping):
        // split the aff payload into three chunks and emit each as one AF line.
        size_t chunk = affsize / 3;
        for (int i = 0; i < 3; ++i) {
            aff2 += "AF ";
            size_t start = (size_t)i * chunk;
            size_t end = (i == 2) ? affsize : start + chunk;
            for (size_t k = start; k < end && k < affsize; ++k) {
                char c = affbuf[k];
                // keep newlines from truncating the alias line prematurely in
                // an uncontrolled way: map raw \n to a literal flag byte 0xff
                // so the fuzzer's bytes still land inside decode_flags.
                if (c == '\n' || c == '\r')
                    aff2 += (char)0xff;
                else
                    aff2 += c;
            }
            aff2 += '\n';
        }
        // A rule line referencing alias index 1 so the alias array is used.
        aff2 += "SFX A Y 1\n";
        aff2 += "SFX A 0 x 1\n";

        // Minimal UTF-8 dictionary referencing alias index 1.
        std::string dic2 = "1\nword/1\n";

        write_file("/tmp/test2.aff", aff2.data(), aff2.size());
        write_file("/tmp/test2.dic", dic2.data(), dic2.size());

        try {
            Hunspell dict2("/tmp/test2.aff", "/tmp/test2.dic");
            // Exercise a public entry point not used by the primary path:
            // add_dic loads an additional dictionary into the same manager,
            // multiplying the alias ownership state through another path.
            dict2.add_dic("/tmp/test.dic");
            std::string w = word.empty() ? std::string("word") : word;
            if (!dict2.spell(w))
                dict2.suggest(w);
            // destruction of dict2 here walks HashMgr::~HashMgr /
            // free_table / free_flag for the UTF-8 alias buffers.
        } catch (...) {
            return 0;
        }
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */