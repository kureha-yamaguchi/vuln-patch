#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <sstream>
#include <hunspell/hunspell.hxx>

// Write a buffer to a path.
static void write_file(const char* path, const std::string& content) {
    std::ofstream f(path, std::ios_base::out | std::ios_base::trunc | std::ios_base::binary);
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    f.close();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes plus a payload.
    if (size < 4)
        return 0;

    // Carve controlling fields for H2 (decode_flags via AF alias indices).
    //  b0: declared AF count (fed verbatim into "AF <count>" header line)
    //  b1: number of AF entry lines we actually emit (may mismatch b0)
    //  b2: signedness/encoding selector for the alias index tokens
    //  b3: base alias index value used in dic word flag field
    uint8_t decl_count   = data[0];
    uint8_t emit_lines   = data[1];
    uint8_t enc_sel      = data[2];
    uint8_t base_index   = data[3];

    const uint8_t* payload = data + 4;
    size_t payload_len = size - 4;

    // --- Build the .aff file: force FLAG num dialect + AF alias table. ---
    std::ostringstream aff;
    aff << "SET UTF-8\n";
    aff << "FLAG num\n";

    // Declared alias count straight from a fuzz byte (unclamped range).
    aff << "AF " << static_cast<unsigned>(decl_count) << "\n";

    // Emit alias definition lines. Each line is a space/comma separated list
    // of numeric flags fed to decode_flags() during parse_aliasf(). We weave
    // the fuzz payload into these flag lists and deliberately allow negatives,
    // huge values, and ONLYUPCASEFLAG-adjacent numbers (65511).
    unsigned lines = static_cast<unsigned>(emit_lines);
    if (lines > 64) lines = 64; // keep per-input work small
    size_t pcur = 0;
    for (unsigned i = 0; i < lines; ++i) {
        aff << "AF ";
        // pull up to 3 flag tokens per line from the payload
        for (int k = 0; k < 3; ++k) {
            int v;
            if (pcur < payload_len) {
                v = static_cast<int>(payload[pcur++]);
            } else {
                v = static_cast<int>(base_index) + i + k;
            }
            // encoding selector decides how we emit the token value
            switch (enc_sel & 0x3) {
                case 0: aff << v;              break; // plain small int
                case 1: aff << (v - 128);      break; // may be negative
                case 2: aff << (65511 - v);    break; // near ONLYUPCASEFLAG
                default: aff << (v * 257);     break; // may overflow ushort
            }
            if (k < 2) aff << (((enc_sel >> 2) & 1) ? ',' : ' ');
        }
        aff << "\n";
    }

    // Append some raw payload bytes as extra aff lines so mutations of the
    // PoC (which carried "FLAG num\nAF ...\n...") still flow through.
    if (payload_len > pcur) {
        aff.write(reinterpret_cast<const char*>(payload + pcur),
                  static_cast<std::streamsize>(payload_len - pcur));
        aff << "\n";
    }

    // --- Build the .dic file: words whose flag field is a numeric alias idx. ---
    std::ostringstream dic;
    dic << "3\n";
    // 1) word referencing a (possibly negative) alias index -> decode_flags ALIAS path
    {
        int widx;
        switch (enc_sel & 0x3) {
            case 0: widx = static_cast<int>(base_index);          break;
            case 1: widx = static_cast<int>(base_index) - 128;    break; // negative
            case 2: widx = static_cast<int>(base_index) + 1000;   break; // out of range
            default: widx = -static_cast<int>(base_index) - 1;    break; // negative
        }
        dic << "word/" << widx << "\n";
    }
    // 2) capitalized word so add_hidden_capitalized_word may inject ONLYUPCASEFLAG
    {
        dic << "Word/" << static_cast<unsigned>(decl_count) << "\n";
    }
    // 3) a word pointing at alias 1 (common valid-ish index)
    {
        dic << "test/1\n";
    }

    write_file("/tmp/h2_test.aff", aff.str());
    write_file("/tmp/h2_test.dic", dic.str());

    // --- Load through the public API; this parses AF via parse_aliasf ->
    //     decode_flags (frame #4/#5 of the alloc trace). ---
    Hunspell dict("/tmp/h2_test.aff", "/tmp/h2_test.dic");

    // NEW ROUTE: exercise public accessors that read HashMgr-derived state
    // (encoding / wordchars) before any spelling, so that on the FIXED build
    // the whole harness runs and the fuzzer explores from here. These are
    // entry points not in the already-covered call list.
    const char* enc = dict.get_dict_encoding().c_str();
    volatile size_t enc_len = enc ? strlen(enc) : 0;
    (void)enc_len;

    const std::string& wc = dict.get_wordchars_cpp();
    volatile size_t wc_len = wc.size();
    (void)wc_len;

    // Drive the parsed alias state through normal lookup paths too, so the
    // borrowed-vs-owned astr pointers get walked.
    std::string w1("word");
    if (!dict.spell(w1))
        dict.suggest(w1);

    std::string w2("Word");
    if (!dict.spell(w2))
        dict.suggest(w2);

    std::string w3("test");
    (void)dict.spell(w3);

    // Destruction of `dict` here drives into HunspellImpl::~HunspellImpl ->
    // HashMgr::~HashMgr -> free_table (the anchored crash site) along the
    // AF-alias / numeric-flag / capitalized-word route shaped above.
    return 0;
}