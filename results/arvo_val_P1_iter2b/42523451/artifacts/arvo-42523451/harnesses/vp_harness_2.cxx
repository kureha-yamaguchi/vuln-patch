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

// Route: same byte mapping as the reference harness (word / aff / dic split),
// but before the Hunspell object is torn down we drive the parsed alias state
// through additional public entry points that the accepted harnesses do not
// call:
//   - add_dic(): constructs a SECOND HashMgr in m_HMgrs from the same .aff,
//     so parse_aliasf/decode_flags run again and ~HunspellImpl must destroy
//     several HashMgr instances (multiple ~HashMgr / free_table / free_flag).
//   - add_with_affix(): with AF aliases the new entry may share the alias
//     flag vector of the example word, a different way to get two owners of
//     one flag buffer.
//   - add()/remove(): insert / tombstone runtime entries whose flag storage
//     is released in free_table.
//   - generate(): walks flags of the stored entries.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *udata, size_t size)
{
    const char *data = reinterpret_cast<const char *>(udata);
    if (size < 1)
        return 0;
    // use first byte as len of following word (same semantics as reference)
    int wordlen = data[0];
    ++data;
    --size;
    if (wordlen > size)
        return 0;

    std::ofstream wrd("/tmp/test.word", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    wrd.write(data, wordlen);
    wrd.close();

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // take the rest and split into two, to make aff and dic
    size_t affsize = size / 2;
    std::ofstream aff("/tmp/test.aff", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(data, affsize);
    aff.close();

    size_t dicsize = size - affsize;
    std::ofstream dic("/tmp/test.dic", std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(data + affsize, dicsize);
    dic.close();

    {
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Second HashMgr parsed from the same aff/dic pair.
        dict.add_dic("/tmp/test.dic");

        // Runtime dictionary mutations that touch flag storage.
        dict.add(word);
        // Use the first dic line's token (if any) as an example word for
        // add_with_affix so it can pick up alias-encoded flags.
        std::string example;
        {
            const char *d = data + affsize;
            size_t i = 0;
            // skip first line (word count)
            while (i < dicsize && d[i] != '\n') ++i;
            if (i < dicsize) ++i;
            size_t start = i;
            while (i < dicsize && d[i] != '\n' && d[i] != '/' && d[i] != ' ' && d[i] != '\t') ++i;
            example.assign(d + start, i - start);
        }
        if (example.empty())
            example = word;
        dict.add_with_affix(word, example);
        dict.add_with_affix(example, example);

        if (!dict.spell(word))
            dict.suggest(word);

        std::vector<std::string> gen = dict.generate(word, example);
        (void)gen;

        dict.remove(word);
        dict.spell(word);
        // destruction of dict -> ~Hunspell -> ~HunspellImpl -> ~HashMgr (x N)
    }

    return 0;
}