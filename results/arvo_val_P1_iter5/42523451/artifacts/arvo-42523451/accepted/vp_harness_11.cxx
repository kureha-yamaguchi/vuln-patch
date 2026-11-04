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

// Build the AF-alias dialect container in the harness (fixed header lines that
// make parse_aliasf take the alias branch), then splice the fuzz bytes into the
// fields that matter: the AF count, the per-alias flag strings, and the dic
// word/flag-index bytes. The fuzzer owns all of those unchecked.
//
// H1 route (free_table) anchored by an AF alias table + dic words referencing
// alias indices; NEW ROUTE opened by driving a SECOND dictionary through the
// public add_dic entry so destruction walks m_HMgrs with multiple HashMgr
// objects (container-level ownership), and by calling get_dict_encoding -- a
// public entry point not exercised by the earlier single-dict harnesses --
// before the anchored teardown.

static void write_file(const char* path, const std::string& s) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(s.data(), static_cast<std::streamsize>(s.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    // Carve controlling fields from the fuzz bytes -- give the fuzzer the whole
    // range, do not clamp to "safe" values.
    //   byte[0] : declared AF alias count (may disagree with lines emitted)
    //   byte[1] : number of AF lines we actually emit
    //   byte[2] : a word length for a dic entry
    //   byte[3] : flag/encoding selector
    unsigned af_count   = data[0];               // declared count in "AF <n>"
    unsigned af_lines   = data[1] & 0x1F;        // actual emitted lines
    unsigned wordlen    = data[2];
    unsigned sel        = data[3];

    const uint8_t* p = data + 4;
    size_t rem = size - 4;

    // Remaining bytes become the raw material for alias flag strings and dic
    // word bytes. Split roughly in half.
    size_t half = rem / 2;
    const uint8_t* flagbytes = p;
    size_t flagbytes_n = half;
    const uint8_t* wordbytes = p + half;
    size_t wordbytes_n = rem - half;

    // ----- Build the primary .aff in the AF-alias dialect (anchor PoC form) ---
    std::string aff;
    // flag encoding type -- vary dialect so the fuzzer explores FLAG num / long
    // / UTF-8 / default byte decode_flags paths.
    switch (sel & 3) {
        case 0: aff += "FLAG num\n";    break;
        case 1: aff += "FLAG long\n";   break;
        case 2: aff += "FLAG UTF-8\n";  break;
        default: /* default byte flags */ break;
    }

    // Declared AF count -- deliberately may mismatch the emitted line count.
    {
        char buf[32];
        std::snprintf(buf, sizeof(buf), "AF %u\n", af_count);
        aff += buf;
    }

    // Emit af_lines "AF <flags>" lines, each carved from flagbytes. These feed
    // decode_flags via parse_aliasf; negative / out-of-range / non-numeric
    // content is intentional.
    size_t fi = 0;
    for (unsigned i = 0; i < af_lines; ++i) {
        aff += "AF ";
        // take up to 8 bytes of raw flag text for this alias line
        size_t take = 8;
        for (size_t k = 0; k < take && fi < flagbytes_n; ++k, ++fi) {
            char c = static_cast<char>(flagbytes[fi]);
            if (c == '\n' || c == '\r' || c == '\0')
                c = ' ';
            aff += c;
        }
        aff += '\n';
    }

    // ----- Build the primary .dic referencing alias indices --------------------
    std::string dic;
    dic += "1\n";
    {
        // one word with a flag field that references an alias index
        std::string word;
        for (unsigned k = 0; k < wordlen && k < wordbytes_n; ++k) {
            char c = static_cast<char>(wordbytes[k]);
            if (c == '\n' || c == '\r' || c == '\0' || c == '/')
                c = 'a';
            word += c;
        }
        if (word.empty())
            word = "a";
        // index into the alias table (unchecked -- may exceed af_count)
        unsigned idx = (af_count ? (data[0]) : 1);
        char buf[32];
        std::snprintf(buf, sizeof(buf), "%s/%u\n", word.c_str(), idx);
        dic += buf;
    }

    write_file("/tmp/h1.aff", aff);
    write_file("/tmp/h1.dic", dic);

    // Build a SECOND dictionary, also in the AF-alias dialect but with its own
    // (possibly different) alias contents, to drive the m_HMgrs container route.
    std::string aff2 = "FLAG num\nAF 1\nAF 1\n";
    std::string dic2 = "1\nword/1\n";
    write_file("/tmp/h1b.aff", aff2);
    write_file("/tmp/h1b.dic", dic2);

    {
        // Primary construction -> parse_aliasf -> decode_flags -> add_word.
        Hunspell dict("/tmp/h1.aff", "/tmp/h1.dic");

        // NEW public entry point not in the covered list for this set: pull the
        // dictionary encoding before destruction (real, cheap work that runs on
        // the fixed build).
        const char* enc = dict.get_dict_encoding().c_str();
        (void)enc;

        // Open the container route: load a second AF-alias dictionary via the
        // public add_dic entry so HunspellImpl::~HunspellImpl walks multiple
        // HashMgr objects in m_HMgrs, each with its own aliasf[] to free.
        dict.add_dic("/tmp/h1b.aff");

        // Exercise an entry so the second HashMgr's alias flags are actually
        // consulted (drives decode_flags state for the added dict too).
        std::string probe = "word";
        if (!dict.spell(probe))
            dict.suggest(probe);

        // Destruction here runs Hunspell::~Hunspell -> HunspellImpl::~HunspellImpl
        // -> for each HashMgr: ~HashMgr -> free_table(), the anchored region,
        // now reached through a multi-HashMgr container path.
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */