#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>
#include <sstream>

#include <hunspell/hunspell.hxx>

// This harness anchors on the known compound_check crash reached through
// Hunspell::suggest, but opens a NEW route into the suggestion region by
// driving the parsed dictionary state through add_with_affix()/add()/remove()
// (dynamic dictionary mutation) BEFORE issuing the anchored suggest() call,
// and adds a metamorphic oracle: suggest() must be deterministic across two
// invocations on identical dictionary state (same word -> same suggestions).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness byte->API mapping so the recorded PoC stays
    // a valid seed: first byte is the word length, followed by the word, then
    // the remaining bytes split in half into .aff and .dic.
    const char *d = reinterpret_cast<const char *>(data);
    int wordlen = static_cast<unsigned char>(d[0]);
    ++d;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(d, wordlen);
    d += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(d, affsize);
        aff.close();
    }

    size_t dicsize = size - affsize;
    {
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(d + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // NEW ROUTE: mutate the live dictionary before suggesting.
    // These public entry points change the in-memory hash/affix state that
    // SuggestMgr::checkword -> AffixMgr::compound_check consult, so the
    // anchored suggest() below runs against a dictionary shape the static
    // corpus never produced.
    if (!word.empty()) {
        // derive an affix-reference word from the remaining dic bytes
        std::string example;
        if (dicsize > 0) {
            size_t take = dicsize < 32 ? dicsize : 32;
            example.assign(d + affsize, take);
            // strip control/newline bytes so the API gets a plausible token
            for (size_t i = 0; i < example.size(); ++i) {
                unsigned char c = static_cast<unsigned char>(example[i]);
                if (c == '\n' || c == '\r' || c == '\t' || c == '\0')
                    example[i] = 'a';
            }
        }

        // add_with_affix() copies affix flags from an existing dictionary word;
        // if `example` is a valid stem this injects a new compound-capable entry.
        if (!example.empty())
            dict.add_with_affix(word, example);

        // plain add() of the fuzzed word itself
        dict.add(word);

        // and remove it again to exercise the deletion path
        dict.remove(word);
    }

    // Anchor: drive the fuzzed word into the suggestion region (this is the
    // path that reaches AffixMgr::compound_check via SuggestMgr::checkword).
    std::vector<std::string> first;
    if (!dict.spell(word)) {
        first = dict.suggest(word);
    }

    // METAMORPHIC ORACLE: suggest() is a pure query over immutable dictionary
    // state once loading is done; invoking it twice on the same word with no
    // intervening mutation must yield identical output. A divergence indicates
    // reliance on stale/uninitialised per-call state (e.g. the timelimit
    // thread-locals or reused scratch buffers in the compound_check region)
    // that no sanitizer flags on its own.
    {
        std::vector<std::string> again = dict.suggest(word);
        std::vector<std::string> check = dict.suggest(word);
        if (again.size() != check.size()) {
            fprintf(stderr,
                    "[oracle:suggest-determinism] suggest(word) size disagreed: %zu vs %zu\n",
                    again.size(), check.size());
            std::abort();
        }
        for (size_t i = 0; i < again.size(); ++i) {
            if (again[i] != check[i]) {
                fprintf(stderr,
                        "[oracle:suggest-determinism] suggest(word)[%zu] disagreed\n", i);
                std::abort();
            }
        }
    }

    // Also exercise a sibling public query path on the same mutated state so
    // the fuzzer has a second lever into the region.
    (void)dict.analyze(word);
    (void)dict.stem(word);

    return 0;
}