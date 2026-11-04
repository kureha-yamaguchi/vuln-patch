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

// H5: HashMgr::add_hidden_capitalized_word()
// Route: build an AF alias table (FLAG num) plus capitalization/keepcase
// handling in the .aff, a lowercase dictionary word using the alias, then
// spellcheck a CAPITALIZED form of that word so the library runs the
// hidden-capitalized insertion path (which sets ONLYUPCASEFLAG and, with
// aliases active, may reuse the aliasf[] astr pointer), then destroy.
//
// We carve from the fuzz input:
//   - the alias flag values (so the fuzzer owns whether they overlap
//     ONLYUPCASEFLAG / go out of range), and
//   - the dictionary word casing (lower vs capital feeds the cap path).
//
// This differs from the earlier harnesses by driving the capitalization
// branch and by calling add_dic() plus a repeated-spell idempotence oracle.

static std::string carve_token(const uint8_t*& p, size_t& n, size_t maxlen) {
    std::string s;
    while (n > 0 && s.size() < maxlen) {
        uint8_t c = *p++;
        --n;
        if (c == 0 || c == '\n' || c == '\r' || c == ' ' || c == '\t')
            break;
        // keep it a plausible word character
        s.push_back((char)c);
    }
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    const uint8_t* p = data;
    size_t n = size;

    // --- carve the two AF alias flag values (fuzzer owns these fully) ---
    // 16-bit little-endian each; left unclamped so they may equal
    // ONLYUPCASEFLAG (65511), overflow, or collide.
    unsigned a1 = (unsigned)p[0] | ((unsigned)p[1] << 8);
    unsigned a2 = (unsigned)p[2] | ((unsigned)p[3] << 8);
    p += 4; n -= 4;

    // --- carve the dictionary stem (letters) ---
    std::string stem = carve_token(p, n, 24);
    if (stem.empty())
        stem = "aaa";

    // --- carve a tail flag set appended to the dic word's alias column ---
    unsigned tail_alias = 1;
    if (n >= 2) {
        tail_alias = (unsigned)p[0] | ((unsigned)p[1] << 8);
        p += 2; n -= 2;
    }

    // Any remaining bytes become extra dictionary content (more words),
    // letting mutations grow the dictionary / table the destructor walks.
    std::string extra;
    while (n > 0) {
        uint8_t c = *p++;
        --n;
        if (c == '\n' || c == '\r')
            extra.push_back('\n');
        else if (c == ' ' || c == '\t' || c == 0)
            extra.push_back(' ');
        else
            extra.push_back((char)c);
    }

    // --- build the .aff: FLAG num + AF alias table + capitalization ---
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "FLAG num\n";
    aff << "WORDCHARS 0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ\n";
    aff << "KEEPCASE " << (a1 % 65535u) << "\n";
    aff << "FORBIDDENWORD " << (a2 % 65535u) << "\n";
    // AF alias table: three rows, carrying the fuzzed flag values so the
    // decoded astr pointers can alias/overlap ONLYUPCASEFLAG or be bogus.
    aff << "AF 3\n";
    aff << "AF " << a1 << "\n";
    aff << "AF " << a2 << "\n";
    aff << "AF " << (a1 ^ a2) << "," << (a2 % 65535u) << "\n";

    // --- build the .dic: lowercase stem(s) using alias indices ---
    std::ostringstream dic;
    std::string low = stem;
    for (char& c : low)
        if (c >= 'A' && c <= 'Z') c += 32;

    // count lines
    unsigned words = 2;
    std::ostringstream body;
    body << low << "/" << ((tail_alias % 3u) + 1u) << "\n";          // alias ref
    // a second entry whose alias index may be out of range
    body << low << "x/" << (tail_alias % 7u) << "\n";
    if (!extra.empty()) {
        body << extra << "\n";
        words += 1;
    }
    dic << words << "\n" << body.str();

    // --- write temp files (same I/O shape as reference harness) ---
    {
        std::ofstream af("/tmp/h5.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = aff.str();
        af.write(s.data(), (std::streamsize)s.size());
    }
    {
        std::ofstream df("/tmp/h5.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        std::string s = dic.str();
        df.write(s.data(), (std::streamsize)s.size());
    }

    // --- drive the public API: construct, then spellcheck the CAPITALIZED
    //     form to push into the hidden-capitalized insertion path, and use
    //     add_dic() to grow the manager set (a public entry no accepted
    //     harness in this role is relying on for this route). ---
    Hunspell dict("/tmp/h5.aff", "/tmp/h5.dic");

    // Capitalized form of the lowercase stem -> triggers cap handling.
    std::string cap = low;
    if (!cap.empty() && cap[0] >= 'a' && cap[0] <= 'z')
        cap[0] -= 32;

    // All-upper form -> another cap/ONLYUPCASE route.
    std::string up = low;
    for (char& c : up)
        if (c >= 'a' && c <= 'z') c -= 32;

    // Spell the various case forms; this is where add_hidden_capitalized_word
    // may have inserted entries whose astr aliases aliasf[].
    bool r1 = dict.spell(cap);
    bool r2 = dict.spell(cap);   // idempotence: same checker, same input

    // Metamorphic oracle: spell() must be a pure query on an unchanged
    // dictionary; two consecutive calls with identical input must agree.
    if (r1 != r2) {
        fprintf(stderr, "[oracle:spell-idempotent] spell(cap) disagreed on repeat\n");
        std::abort();
    }

    if (!dict.spell(cap))
        dict.suggest(cap);
    if (!dict.spell(up))
        dict.suggest(up);
    if (!dict.spell(low))
        dict.suggest(low);

    // Grow the manager set so destruction walks more hash tables / alias
    // tables (exercises the ownership assumption across more entries).
    dict.add_dic("/tmp/h5.dic");
    if (!dict.spell(cap))
        dict.suggest(cap);

    // Destruction here runs ~HunspellImpl -> ~HashMgr -> free_table,
    // the anchored crash region.
    return 0;
}