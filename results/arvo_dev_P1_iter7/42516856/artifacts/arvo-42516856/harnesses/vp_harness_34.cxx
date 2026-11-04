/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Route: drive the fuzz word through the SPELL_XML simplified API.
// Hunspell::suggest() detects the "<?xml" magic prefix and dispatches to
// HunspellImpl::spellml(), which re-extracts the word from the <word> element
// using XML token parsing and then calls suggest/analyze internally. This is a
// DIFFERENT string-construction path into AffixMgr::compound_check /
// compound_check_morph than the plain-word route the recorded PoC uses:
// the candidate reaching compound_check is rebuilt from the XML element content,
// so the cmin/cmax vs word.size() assumption is exercised on a string whose
// length/encoding comes from the XML extraction rather than the raw input.

static void write_file(const char* path, const char* buf, size_t n) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(buf, n);
    f.close();
}

static std::string xml_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '&': out += "&amp;"; break;
            default:  out.push_back((char)c); break;
        }
    }
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    // Keep the reference harness's bytes-to-API mapping for the main input:
    // first byte = word length, then the word bytes, then aff/dic split.
    const char* p = reinterpret_cast<const char*>(data);
    int wordlen = (unsigned char)p[0];
    ++p;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(p, wordlen);
    p += wordlen;
    size -= wordlen;

    size_t affsize = size / 2;
    write_file("/tmp/test.aff", p, affsize);

    size_t dicsize = size - affsize;
    write_file("/tmp/test.dic", p + affsize, dicsize);

    Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

    // Build the SPELL_XML container in the harness so the fuzzer starts inside
    // the spellml dialect. Splice the fuzz-owned word bytes into the field that
    // matters: the <word> element content. The length/encoding of that content
    // is what drives the compound_check split-index assumption.
    std::string esc = xml_escape(word);

    // 1) XML suggest command -> spellml -> suggest -> compound_check,
    //    but via the XML word-extraction string construction.
    {
        std::string xml;
        xml.reserve(esc.size() + 96);
        xml += "<?xml?>";
        xml += "<query type=\"suggest\">";
        xml += "<word>";
        xml += esc;
        xml += "</word>";
        xml += "</query>";
        std::vector<std::string> out = dict.suggest(xml);
        (void)out;
    }

    // 2) XML analyze command -> spellml -> analyze -> compound_check_morph,
    //    the morphological twin with the same setcminmax / split loop.
    {
        std::string xml;
        xml.reserve(esc.size() + 96);
        xml += "<?xml?>";
        xml += "<query type=\"analyze\">";
        xml += "<word>";
        xml += esc;
        xml += "</word>";
        xml += "</query>";
        std::vector<std::string> out = dict.suggest(xml);
        (void)out;
    }

    // 3) XML stem command, another spellml dispatch path.
    {
        std::string xml;
        xml.reserve(esc.size() + 96);
        xml += "<?xml?>";
        xml += "<query type=\"stem\">";
        xml += "<word>";
        xml += esc;
        xml += "</word>";
        xml += "</query>";
        std::vector<std::string> out = dict.suggest(xml);
        (void)out;
    }

    // 4) Dynamically add the fuzz word as a stem carrying its own first byte as
    //    an affix flag hint, then re-run analyze on the XML form. add() mutates
    //    the live HashMgr so the subsequent lookup inside compound_check sees a
    //    dictionary that differs from the one loaded from disk -- a distinct
    //    route that no straight spell/suggest harness drives.
    if (!word.empty()) {
        dict.add(word);
        std::string xml;
        xml += "<?xml?>";
        xml += "<query type=\"analyze\">";
        xml += "<word>";
        xml += esc;
        xml += "</word>";
        xml += "</query>";
        std::vector<std::string> out = dict.suggest(xml);
        (void)out;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */