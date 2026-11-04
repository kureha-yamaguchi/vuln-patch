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

/*
 * Root-cause probe for the HashMgr double-free.
 *
 * The recorded PoC exercises HashMgr::parse_aliasf() -> decode_flags(): a
 * malformed "AF" alias table (negative / out-of-range alias counts, high-byte
 * flags) can leave the HashMgr in a state whose destructor (via free_table())
 * frees the same block twice. The crash only manifests when the Hunspell
 * object is DESTROYED, i.e. at ~HashMgr -> ~HunspellImpl -> ~Hunspell.
 *
 * The reference harness builds /tmp/test.aff + /tmp/test.dic from the input and
 * constructs Hunspell(aff, dic). We keep that exact bytes->files mapping so the
 * recorded PoC remains a valid seed.
 *
 * EXPLORE BEFORE ANCHOR: before letting the fatal Hunspell object fall out of
 * scope (the anchored destructor path), we drive additional public entry points
 * on a SEPARATE, scoped Hunspell instance so that the same parsed alias state is
 * pushed through query/transform APIs the reference harness never calls
 * (add_dic, analyze, stem, suggest on multiple words, get_dict_encoding,
 * add/remove). These construct & destroy extra HashMgr objects along different
 * call orders, exposing sibling destructor faults.
 *
 * Oracle: destroying two independently-constructed Hunspell objects built from
 * the identical aff/dic bytes must both succeed; if one path's parse leaves a
 * corrupt free-list the destructor double-frees. We also add a consistency
 * oracle: spell() must be deterministic across two fresh objects on the same
 * dictionary — any correct implementation returns the same verdict.
 */

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data8, size_t size) {
    if (size < 1)
        return 0;

    const char* data = reinterpret_cast<const char*>(data8);

    // ---- same carving as the reference harness ----
    int wordlen = static_cast<unsigned char>(data[0]);
    ++data;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    size_t dicsize = size - affsize;

    write_file("/tmp/test.aff", data, affsize);
    write_file("/tmp/test.dic", data + affsize, dicsize);

    // A couple of extra probe words derived from the input bytes so mutations
    // steer different decode_flags() / alias lookup paths.
    std::vector<std::string> probes;
    probes.push_back(word);
    if (dicsize > 0) {
        size_t take = dicsize < 16 ? dicsize : 16;
        probes.push_back(std::string(data + affsize, take));
    }
    probes.push_back(std::string(1, (char)('A' + (wordlen & 7))));

    // ---- EXPLORE: separate scoped instance, drive deeper entry points ----
    // This constructs & tears down an independent HashMgr/HunspellImpl, i.e.
    // it reaches ~HashMgr along a different call order than the anchor below.
    bool firstVerdict = false;
    {
        Hunspell probe("/tmp/test.aff", "/tmp/test.dic");

        // encoding / flag queries touch alias tables parsed from AF lines
        const char* enc = probe.get_dict_encoding().c_str();
        (void)enc;

        for (size_t i = 0; i < probes.size(); ++i) {
            const std::string& w = probes[i];

            bool ok = probe.spell(w);
            if (i == 0)
                firstVerdict = ok;

            if (!ok) {
                std::vector<std::string> sug = probe.suggest(w);
                (void)sug;
            }

            // analyze / stem walk the affix+alias flag decode machinery
            std::vector<std::string> res = probe.analyze(w);
            (void)res;
            std::vector<std::string> st = probe.stem(w);
            (void)st;

            // runtime dictionary mutation re-enters HashMgr add/remove
            probe.add(w);
            probe.remove(w);
        }

        // second dictionary load into the same object -> another HashMgr
        probe.add_dic("/tmp/test.dic");

        // probe destroyed here: first traversal of the destructor path.
    }

    // ---- consistency oracle on a fresh object ----
    // Any correct implementation yields the same spell() verdict for the same
    // word on the same dictionary. A fix that merely suppressed the crash but
    // left the alias table corrupt could disagree.
    {
        Hunspell check("/tmp/test.aff", "/tmp/test.dic");
        bool secondVerdict = check.spell(word);
        if (secondVerdict != firstVerdict) {
            fprintf(stderr,
                    "[oracle:spell-determinism] spell() verdict differs across "
                    "two fresh Hunspell objects built from identical input\n");
            std::abort();
        }
        // check destroyed here.
    }

    // ---- ANCHOR: reproduce the recorded destructor double-free path ----
    // Construct exactly as the reference harness did and let it fall out of
    // scope so ~Hunspell -> ~HunspellImpl -> ~HashMgr -> free_table() runs on
    // the PoC-shaped input.
    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        if (!dict.spell(word))
            dict.suggest(word);

        // dict destroyed here -> the anchored crash site.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */