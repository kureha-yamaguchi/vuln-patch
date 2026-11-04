/* -*- Mode: C++; tab-width: 4; indent-tabs-mode: nil; c-basic-offset: 4 -*- */
#include <hunspell/hunspell.hxx>
#include <fstream>
#include <sstream>
#include <string>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* rawdata, size_t rawsize) {
    // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
    // PoC remains a valid seed that reaches the aff parser / HashMgr destructor.
    const char* data = reinterpret_cast<const char*>(rawdata);
    size_t size = rawsize;

    if (size < 1)
        return 0;

    // first byte: length of the word (same as reference)
    int wordlen = (unsigned char)data[0];
    ++data;
    --size;
    if ((size_t)wordlen > size)
        return 0;

    std::string word(data, wordlen);
    data += wordlen;
    size -= wordlen;

    // split remainder into aff and dic (same as reference)
    size_t affsize = size / 2;
    std::string affbody(data, affsize);

    size_t dicsize = size - affsize;
    std::string dicbody(data + affsize, dicsize);

    // EXPLORATION: splice an AM alias header into the aff so the library takes
    // the aliasm parse branch and populates the aliasm vector, exercising the
    // aliasm delete[] loop in HashMgr::~HashMgr (sibling H5). We prepend the
    // scaffold but keep the fuzzed affbody intact so the PoC's own AF lines
    // still reach parse_aliasf/decode_flags as before.
    //
    // The AM count and AM lines are fed from the fuzz-controlled aff bytes:
    // declaring more AM entries than lines, or malformed AM content, drives the
    // aliasm vector into inconsistent/short states at destruction time.
    std::string aff;
    aff.reserve(affbody.size() + 64);
    aff += "FLAG num\n";
    aff += "AM 3\n";      // declare more AM aliases than we will provide
    aff += "AM foo\n";    // one short/malformed AM line; rest declared-but-missing
    aff += affbody;       // the fuzzer owns the rest of the aff dialect

    // Write out the aff/dic/word files the same way the reference harness does.
    {
        std::ofstream wrd("/tmp/test.word",
                          std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        wrd.write(word.data(), (std::streamsize)word.size());
        wrd.close();
    }
    {
        std::ofstream affout("/tmp/test.aff",
                             std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        affout.write(aff.data(), (std::streamsize)aff.size());
        affout.close();
    }
    {
        std::ofstream dicout("/tmp/test.dic",
                             std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
        dicout.write(dicbody.data(), (std::streamsize)dicbody.size());
        dicout.close();
    }

    try {
        // Construct a dictionary: this parses the aff (incl. AM table) and dic.
        Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

        // Drive the parsed state through sibling entry points that no accepted
        // harness exercises on this route, so on the FIXED build the whole
        // harness runs and explores from here.
        std::vector<std::string> suggestions = dict.suggest(word);
        (void)suggestions;

        std::vector<std::string> stems = dict.stem(word);
        (void)stems;

        // analyze() is the morphological path; walks the same flag/alias tables.
        std::vector<std::string> analysis = dict.analyze(word);
        (void)analysis;

        if (!dict.spell(word)) {
            dict.suggest(word);
        }

        // On scope exit, ~Hunspell -> ~HunspellImpl -> ~HashMgr runs the
        // aliasm delete[] loop against the AM table built above.
    } catch (...) {
        return 0;
    }

    return 0;
}

/* vim:set shiftwidth=4 softtabstop=4 expandtab: */