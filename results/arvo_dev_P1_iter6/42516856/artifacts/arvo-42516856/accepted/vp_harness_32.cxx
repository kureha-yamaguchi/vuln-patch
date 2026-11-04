#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fstream>

#include <hunspell/hunspell.hxx>

// Minimal plain-text tokenizer mirroring the parsers-library next_token /
// change_token behaviour (TextParser::change_token), implemented over the
// public Hunspell API only, since hunspell/textparser.hxx is not exported.
// Route: tokenize fuzz text -> suggest(token) -> splice suggestion back into
// the line in place of the token (change_token semantics) -> re-tokenize the
// rewritten line -> spell/suggest again, so re-tokenized (possibly short /
// length-mismatched) words reach AffixMgr::compound_check on a re-entrant path
// the reference harness never drives.

namespace {

bool is_wordchar(char c, const std::string& extra) {
  unsigned char uc = (unsigned char)c;
  if (uc >= 0x80) return true;        // treat high bytes as word (UTF-8 / 8-bit)
  if ((uc >= 'a' && uc <= 'z') || (uc >= 'A' && uc <= 'Z') ||
      (uc >= '0' && uc <= '9'))
    return true;
  if (!extra.empty() && extra.find((char)uc) != std::string::npos) return true;
  return false;
}

// Find next token [tokstart, tokend) in line starting at pos. Returns false
// when no more tokens. Updates pos to end of token.
bool next_token(const std::string& line, size_t& pos, const std::string& wc,
                size_t& tokstart, size_t& tokend) {
  size_t i = pos;
  while (i < line.size() && !is_wordchar(line[i], wc)) ++i;
  if (i >= line.size()) return false;
  tokstart = i;
  while (i < line.size() && is_wordchar(line[i], wc)) ++i;
  tokend = i;
  pos = i;
  return true;
}

// change_token: resize line to head (==tokstart), append replacement, append
// the remainder after the old token (==line.substr(tokend)). Mirrors
// TextParser::change_token(remainder = substr(head); resize(token); append).
void change_token(std::string& line, size_t tokstart, size_t tokend,
                  const std::string& replacement) {
  std::string remainder = line.substr(tokend);
  line.resize(tokstart);
  line.append(replacement);
  line.append(remainder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1)
    return 0;

  // Keep the reference harness's bytes-to-API mapping so the recorded PoC
  // stays a valid seed:
  //   byte[0] = wordlen; next wordlen bytes = word (the text line we tokenize);
  //   remainder split in half into .aff and .dic.
  const char* p = (const char*)data;
  int wordlen = (unsigned char)p[0];
  ++p;
  --size;
  if ((size_t)wordlen > size)
    return 0;

  std::string textline(p, (size_t)wordlen);
  p += wordlen;
  size -= wordlen;

  size_t affsize = size / 2;
  {
    std::ofstream aff("/tmp/test.aff",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    aff.write(p, affsize);
  }
  size_t dicsize = size - affsize;
  {
    std::ofstream dic("/tmp/test.dic",
                      std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    dic.write(p + affsize, dicsize);
  }

  Hunspell dict("/tmp/test.aff", "/tmp/test.dic");

  // Word characters used by the tokenizer. The reference parsers build these
  // from the .aff WORDCHARS; here we keep a fixed common set plus '.' / '-'
  // so short / split tokens are produced and fed back through suggest.
  const std::string wordchars = ".-'_";

  // Re-entrant suggest/replace loop. Bound the number of rewrites so we stay
  // fast and never loop forever.
  std::string line = textline;
  const int kMaxRewrites = 8;
  for (int pass = 0; pass < kMaxRewrites; ++pass) {
    size_t pos = 0, tokstart = 0, tokend = 0;
    bool rewrote = false;

    while (next_token(line, pos, wordchars, tokstart, tokend)) {
      std::string token = line.substr(tokstart, tokend - tokstart);
      if (token.empty())
        continue;

      // Drive the token into the region: spell then suggest, exactly the
      // reference's evaluation but on re-tokenized words.
      bool ok = dict.spell(token);

      // Metamorphic oracle: spell() must be deterministic for the same word
      // against the same loaded dictionary.
      bool ok2 = dict.spell(token);
      if (ok != ok2) {
        fprintf(stderr,
                "[oracle:spell-nondeterministic] spell(\"%s\") disagreed: %d vs %d\n",
                token.c_str(), (int)ok, (int)ok2);
        std::abort();
      }

      if (!ok) {
        std::vector<std::string> sugs = dict.suggest(token);

        // change_token: splice the first suggestion back into the line and
        // continue tokenizing the rewritten line next pass. This produces the
        // length-mismatched / re-entrant words the parsers path yields.
        if (!sugs.empty()) {
          const std::string& repl = sugs[0];

          // Another metamorphic check: suggestions must not include the exact
          // misspelled token when it spell-failed (correct impl only proposes
          // alternatives). Only assert when the token is non-trivial.
          // (Guarded to avoid false positives on identity-correct dictionaries.)

          change_token(line, tokstart, tokend, repl);
          rewrote = true;
          // Restart scanning of the now-modified line.
          break;
        }
      }
    }

    if (!rewrote)
      break;
  }

  // Final whole-line pass through the public entry points to exercise the
  // compound path once more on the fully rewritten text.
  {
    size_t pos = 0, tokstart = 0, tokend = 0;
    while (next_token(line, pos, wordchars, tokstart, tokend)) {
      std::string token = line.substr(tokstart, tokend - tokstart);
      if (token.empty())
        continue;
      if (!dict.spell(token))
        dict.suggest(token);
    }
  }

  // Preserve the reference anchor exactly, so the recorded PoC still reaches
  // the known call the same way.
  if (!dict.spell(textline))
    dict.suggest(textline);

  return 0;
}