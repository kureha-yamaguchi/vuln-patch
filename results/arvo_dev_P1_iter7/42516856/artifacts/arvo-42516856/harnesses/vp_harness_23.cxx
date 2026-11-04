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

/*
 * H7: HunspellImpl::spellml -> suggest/analyze.
 *
 * Route: wrap the fuzz-owned word in a SPELLML XML query and pass it to
 * Hunspell::suggest().  suggest_internal() recognises the SPELL_XML magic
 * prefix and dispatches to HunspellImpl::spellml(), which re-extracts the
 * word from <word>...</word> and calls back into suggest()/analyze() with a
 * freshly reconstructed string.  That string takes a different construction
 * path than the plain-word PoC (no leading-byte length, re-extracted from the
 * XML token with find() offsets), so it can carry trailing UTF-8 fragments or
 * odd lengths straight into AffixMgr::compound_check's cmin/cmax/word[i±1]
 * indexing.
 *
 * We keep the reference harness's bytes->API mapping for the anchor: first
 * byte = word length, then the word, then aff/dic split in half.  Then we
 * diverge: instead of calling suggest() on the plain word, we call it on the
 * SPELLML-wrapped word, opening the spellml route into the region.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    const char *p = reinterpret_cast<const char *>(data);

    // first byte: length of the word (same mapping as the reference harness)
    int wordlen = static_cast<unsigned char>(p[0]);
    ++p;
    --size;
    if (static_cast<size_t>(wordlen) > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    // split the remainder into aff + dic
    size_t affsize = size / 2;

    {
        std::ofstream aff("/tmp/test.aff",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        aff.write(p, affsize);
        aff.close();

        size_t dicsize = size - affsize;
        std::ofstream dic("/tmp/test.dic",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dic.write(p + affsize, dicsize);
        dic.close();
    }

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Build the SPELLML container IN the harness so the fuzzer starts inside
    // the right dialect: suggest_internal() matches the SPELL_XML magic prefix
    // and routes to spellml().  Splice the fuzz-owned word (with its raw,
    // possibly-truncated UTF-8 bytes) into the <word> field.
    //
    // suggest-type query drives spellml -> suggest; this reaches the same
    // compound_check region through a different string-construction path.
    std::string xml_suggest;
    xml_suggest.reserve(word.size() + 64);
    xml_suggest += "<?xml?><query type=\"suggest\"><word>";
    xml_suggest += word;
    xml_suggest += "</word></query>";

    // Drive the real public API through the new route.
    dict.suggest(xml_suggest);

    // Also exercise the analyze dispatch inside spellml (type="analyze"),
    // which feeds the re-extracted word into compound_check_morph / stem via
    // a different branch of the same simplified-XML entry point.
    std::string xml_analyze;
    xml_analyze.reserve(word.size() + 64);
    xml_analyze += "<?xml?><query type=\"analyze\"><word>";
    xml_analyze += word;
    xml_analyze += "</word></query>";

    dict.suggest(xml_analyze);

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */