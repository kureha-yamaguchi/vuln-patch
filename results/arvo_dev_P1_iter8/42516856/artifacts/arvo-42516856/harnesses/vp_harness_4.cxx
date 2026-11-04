#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// H4: drive the fuzzed word through SuggestMgr::replchars (REP-table route)
// into testsug -> checkword -> compound_check, by building an .aff container
// in-harness that enables REP + COMPOUNDFLAG + CHECKCOMPOUNDPATTERN with a
// small CPDMIN, then splicing the fuzz-controlled aff bytes after it.
//
// We keep the reference harness's byte-to-API mapping intact so the recorded
// PoC still reaches Hunspell::suggest the same way:
//   byte0 = wordlen, next wordlen bytes = word, rest split in half = aff/dic.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data_in, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data_in);

    // first byte as len of following word (same as reference harness)
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split the rest into aff and dic (same as reference harness)
    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbytes = data;
    const char* dicbytes = data + affsize;

    // Build an .aff container that forces the REP + compound dialect so that
    // replchars() produces candidates that flow into compound_check via the
    // CHECKCOMPOUNDPATTERN branch. The fuzzer-controlled aff bytes are spliced
    // in after our fixed header, so mutation still varies the rest of the aff.
    std::string aff;
    aff += "SET UTF-8\n";
    aff += "TRY esianrtolcdugmphbyfvkwzESIANRTOLCDUGMPHBYFVKWZ'\n";
    aff += "COMPOUNDMIN 1\n";
    aff += "COMPOUNDFLAG A\n";
    aff += "COMPOUNDBEGIN B\n";
    aff += "COMPOUNDEND C\n";
    aff += "COMPOUNDMIDDLE D\n";
    aff += "CHECKCOMPOUNDPATTERN 2\n";
    aff += "CHECKCOMPOUNDPATTERN a b\n";
    aff += "CHECKCOMPOUNDPATTERN xx yy zz\n";
    aff += "REP 3\n";
    aff += "REP a bb\n";
    aff += "REP cc d\n";
    aff += "REP x yyy\n";
    // Splice in the fuzzer-controlled aff bytes so mutation can add/alter
    // option lines (more REP entries, more patterns, other compound flags).
    aff.append(affbytes, affsize);

    // Dictionary: a small fixed set of compound-flagged stems plus the
    // fuzzer-controlled dic bytes. The fixed entries guarantee the compound
    // machinery has material to work with even for degenerate fuzz dics.
    std::string dic;
    dic += "6\n";
    dic += "a/ABCD\n";
    dic += "b/ABCD\n";
    dic += "aa/ABCD\n";
    dic += "bb/ABCD\n";
    dic += "abc/ABCD\n";
    dic += "xyz/ABCD\n";
    dic.append(dicbytes, dicsize);

    {
        std::ofstream afff("/tmp/test.aff",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        afff.write(aff.data(), static_cast<std::streamsize>(aff.size()));
        afff.close();

        std::ofstream dicf("/tmp/test.dic",
                           std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicf.write(dic.data(), static_cast<std::streamsize>(dic.size()));
        dicf.close();
    }

    try {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // New-route exploration: exercise additional public entry points on the
        // same word before the anchored suggest() call, so on a fixed build the
        // whole harness runs and the fuzzer explores from here.
        try { dict.analyze(word); } catch (...) { return 0; }
        try { dict.stem(word); }    catch (...) { return 0; }

        // Anchor: this is where the PoC reproduces. On the fixed build this runs
        // after the exploration above, driving the REP/compound dialect into
        // replchars -> testsug -> checkword -> compound_check.
        if (!dict.spell(word)) {
            dict.suggest(word);
        }

        // Also drive a mutated variant through suggest to open more candidate
        // length boundaries for replchars (shorter/longer than original).
        if (!word.empty()) {
            std::string w2 = word;
            w2.push_back(w2[0]);           // lengthen
            try { dict.suggest(w2); } catch (...) { return 0; }

            std::string w3 = word.substr(0, word.size() > 1 ? word.size() - 1 : 0);
            try { dict.suggest(w3); } catch (...) { return 0; }
        }
    } catch (...) {
        return 0;
    }

    return 0;
}