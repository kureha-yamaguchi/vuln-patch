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
#include <vector>

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    if (n)
        f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* idata, size_t isize) {
    // Keep the reference harness's bytes-to-API mapping so the recorded PoC
    // stays a valid seed: first byte = word length, then word, then split the
    // remainder in half into .aff and .dic.
    const char* data = reinterpret_cast<const char*>(idata);
    size_t size = isize;

    if (size < 1)
        return 0;

    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    const char* affbuf = data;
    const char* dicbuf = data + affsize;

    write_file("/tmp/test.word", word.data(), word.size());
    write_file("/tmp/test.aff", affbuf, affsize);
    write_file("/tmp/test.dic", dicbuf, dicsize);

    // EXPLORE BEFORE ANCHOR.
    //
    // Root cause: parse_aliasf() -> decode_flags() can leave the aliasf
    // vector holding a corrupt/partial entry (e.g. a flag array that gets
    // freed once on the error path and again in HashMgr::~HashMgr via
    // free_table()/free_flag()), producing a double-free at teardown.
    //
    // The already-known crash walks: construct -> spell -> ~Hunspell.
    // To reach the destructor region along a DIFFERENT path, we first drive
    // the parsed object through a battery of other public entry points
    // (add/add_with_affix/stem/analyze/get_dic_encoding), THEN build a
    // SECOND Hunspell over the same corrupt files. Each object re-parses the
    // malformed alias table, so BOTH destructors run the free_table()/
    // free_flag() path, and the stack into the fault differs from the
    // spell()-only reference route.

    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Query entry points that touch the parsed HashMgr state without
        // (on a correct build) crashing.
        const char* enc = dict.get_dic_encoding();
        (void)enc;
        int wc = dict.get_wordchars_utf16(nullptr); // harmless accessor
        (void)wc;

        // Drive the flag/alias machinery through the mutating entry points.
        // add() / add_with_affix() route into HashMgr::add_word and the
        // flag decoding used by the alias table.
        std::vector<std::string> suggestions;

        // ORACLE: adding a word then querying it should report present.
        // This is a relation true of any correct implementation and is not
        // checked by any sanitizer; a fix that suppresses the double-free
        // symptom but leaves the alias table corrupt may still misbehave here.
        int already = dict.spell(word);
        int addrc = dict.add(word);
        if (addrc == 0) {
            int after = dict.spell(word);
            if (!already && !after) {
                // We successfully added a non-empty word, yet the dictionary
                // still claims it is misspelled. That is a genuine logical
                // contradiction (not a sanitizer fault).
                if (!word.empty()) {
                    fprintf(stderr,
                            "[oracle:add-then-spell] add() succeeded for \"%s\" "
                            "but spell() still reports it absent\n",
                            word.c_str());
                    std::abort();
                }
            }
        }

        // add_with_affix using the word itself as the example form; this
        // pulls flags out of an existing entry and re-encodes them, another
        // consumer of the (possibly corrupt) alias flag arrays.
        if (!word.empty())
            dict.add_with_affix(word, word);

        // Morphological / analysis entry points also walk the flag tables.
        dict.analyze(word);
        dict.stem(word);

        // Finally the reference route: spell + suggest. If the alias table is
        // corrupt this may crash here, or the crash may surface at the
        // destructor below along the new path we built above.
        if (!dict.spell(word))
            dict.suggest(word);

        // dict's destructor runs here (first HashMgr::~HashMgr path).
    }

    // SECOND object over the identical corrupt files: re-parse the same alias
    // table and run its destructor too. This gives a distinct dynamic path
    // into HashMgr::~HashMgr / free_table / free_flag (and free_utf_tbl when
    // the .aff declares SET UTF-8), separate from the spell()-only route the
    // prior harness in this set already covered.
    {
        Hunspell dict2("/tmp/test.aff", "/tmp/test.dic");

        // Touch state before teardown so coverage of the re-entrant parse is
        // distinct, then let the destructor fire.
        const char* enc2 = dict2.get_dic_encoding();
        (void)enc2;

        // ORACLE: two independently-constructed dictionaries over the same
        // files must agree on spell() for the same word. A correct parser is
        // deterministic; disagreement signals state corruption during parse
        // (the same family of defect as the double-free).
        // (We compare against a fresh third construction to avoid mutation
        //  side effects from the first object, which added a word.)
        int s2 = dict2.spell(word);
        {
            Hunspell dict3("/tmp/test.aff", "/tmp/test.dic");
            int s3 = dict3.spell(word);
            if (s2 != s3) {
                fprintf(stderr,
                        "[oracle:deterministic-parse] two fresh dictionaries "
                        "over identical files disagree on spell(\"%s\"): %d vs %d\n",
                        word.c_str(), s2, s3);
                std::abort();
            }
            // dict3 destructor
        }
        // dict2 destructor
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */