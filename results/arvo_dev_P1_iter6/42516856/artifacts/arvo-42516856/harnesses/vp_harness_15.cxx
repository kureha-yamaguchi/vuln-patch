/* H6 sibling-bug harness: drive compound_check / morphological twin via
 * public entry points NOT used by accepted harnesses (generate, add, remove,
 * add_with_affix), carving the word length from the fuzz bytes so cmin/cmax
 * assumptions are violated along a new route before the anchored suggest(). */

#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* cdata, size_t csize) {
    const char* data = reinterpret_cast<const char*>(cdata);
    size_t size = csize;

    if (size < 1)
        return 0;

    // --- keep the reference byte-to-API mapping EXACTLY for the anchor ---
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen < 0 || (size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(data, affsize);
        aff.close();
    }
    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(data + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // ------------------------------------------------------------------
    // NEW ROUTE (runs fully on the fixed build, before the anchored call):
    // Use public entry points NOT in the covered set to mutate the loaded
    // dictionary at runtime and drive morphological / generation paths that
    // reach checkword(cpdsuggest) -> compound_check with runtime-added stems.
    // ------------------------------------------------------------------

    // 1) Inject the fuzzed word as a dictionary stem carrying whatever affix
    //    flags the aff file declared. add() / add_with_affix() are public and
    //    NOT in the covered-function list. This changes which first-part
    //    lookups succeed inside compound_check, opening paths the pure
    //    .dic-driven harnesses cannot reach.
    if (!word.empty()) {
        dict.add(word);

        // add_with_affix ties the runtime stem to an existing dictionary
        // entry's affix set, so compound flags can propagate to a word of a
        // length carved from the fuzz bytes -- directly stressing cmin/cmax.
        dict.add_with_affix(word, word);
    }

    // 2) Build an explicit compound candidate whose length is carved from the
    //    fuzz bytes (word doubled / tripled). generate() exercises the
    //    morphological generation path (compound_check's sibling reads),
    //    and analyze()/stem() exercise compound_check_morph. These use the
    //    runtime-added stems from step 1.
    if (!word.empty()) {
        std::string compound = word + word;
        std::string trip = word + word + word;

        // generate(word, pattern-word): public, not in covered set.
        dict.generate(word, compound);
        dict.generate(compound, word);
        dict.generate(trip, word);

        // morphological twins -> compound_check_morph
        dict.analyze(compound);
        dict.stem(compound);
        dict.analyze(trip);
        dict.stem(trip);

        // generate with a vector pattern (other public overload)
        std::vector<std::string> pats;
        pats.push_back(word);
        pats.push_back(compound);
        dict.generate(word, pats);
    }

    // 3) Remove the runtime stem (public remove()) and re-run a morphological
    //    query so the first-part lookup state differs from any seeded run,
    //    keeping compound_check's index drift reachable with a shrunken dict.
    if (!word.empty()) {
        dict.remove(word);
        std::string compound = word + word;
        dict.analyze(compound);
        dict.stem(compound);
    }

    // ------------------------------------------------------------------
    // ANCHOR: keep the reference mapping so the recorded PoC still drives
    // the original API the same way (seeds remain valid).
    // ------------------------------------------------------------------
    if (!dict.spell(word))
        dict.suggest(word);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */