#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Walk the loaded data so the maker-note / entry getters actually run on the
   fixed build (on the vulnerable build the crash happens earlier). */
static void dump_value(ExifEntry *entry, void *) {
    char buf[256];
    exif_entry_get_value(entry, buf, sizeof(buf));
}
static void data_func(ExifContent *content, void *) {
    exif_content_foreach_entry(content, dump_value, NULL);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Carve control bytes from the head of the input:
       - byte 0: chunk size selector (how we slice the stream to exif_loader_write),
                 exercising the re-entrant small-buffer fill path.
       - byte 1: container-shaping selector.
       The rest is the raw EXIF/maker-note payload. */
    const uint8_t chunk_sel = data[0];
    const uint8_t shape = data[1];
    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    /* Build a container the loader's state machine recognizes.
       exif_data_load_data (reached via exif_loader_get_data) looks either for
       the "Exif\0\0" header at the very start, or for a JPEG APP1 segment whose
       bytes 4..9 are "Exif\0\0". We emit an APP1-style framing so the loader's
       JPEG scan path runs, then splice the fuzzer payload after the EXIF header
       so the Apple maker-note offset fields are fully fuzzer-controlled. */
    static const unsigned char ExifHdr[6] = { 'E','x','i','f', 0, 0 };

    std::vector<unsigned char> stream;
    stream.reserve(payload_len + 32);

    switch (shape & 0x3) {
    case 0: {
        /* APP1 framing: FF D8 (SOI) FF E1 <len hi> <len lo> "Exif\0\0" <payload> */
        stream.push_back(0xFF);
        stream.push_back(0xD8);           /* SOI */
        stream.push_back(0xFF);
        stream.push_back(0xE1);           /* APP1 */
        unsigned int seglen = (unsigned int)(2 + 6 + payload_len);
        stream.push_back((unsigned char)((seglen >> 8) & 0xFF));
        stream.push_back((unsigned char)(seglen & 0xFF));
        stream.insert(stream.end(), ExifHdr, ExifHdr + 6);
        if (payload_len)
            stream.insert(stream.end(), payload, payload + payload_len);
        break;
    }
    case 1: {
        /* Raw EXIF: header at the very start, payload follows.
           This mirrors the recorded PoC (which begins "Exif\0\0"), but driven
           through the loader instead of exif_data_new_from_data. */
        stream.insert(stream.end(), ExifHdr, ExifHdr + 6);
        if (payload_len)
            stream.insert(stream.end(), payload, payload + payload_len);
        break;
    }
    default: {
        /* Pass the fuzzer bytes through untouched: lets mutation discover the
           APP1/EXIF signature on its own and keeps the original PoC bytes a
           valid seed (its first bytes are already "Exif\0\0"). */
        stream.insert(stream.end(), payload, payload + payload_len);
        break;
    }
    }

    if (stream.empty())
        return 0;

    ExifLoader *loader = NULL;
    ExifData *ed = NULL;

    try {
        loader = exif_loader_new();
        if (!loader)
            return 0;

        /* Feed the stream to the loader, optionally in chunks, so the internal
           small-buffer fill / EL_READ state transitions are exercised (the
           re-entrant path that exif_data_new_from_data never uses). */
        size_t total = stream.size();
        size_t chunk = (size_t)chunk_sel + 1;      /* 1..256 */
        if (chunk > total)
            chunk = total;

        size_t off = 0;
        while (off < total) {
            size_t n = total - off;
            if (n > chunk)
                n = chunk;
            unsigned char cont =
                exif_loader_write(loader,
                                  const_cast<unsigned char *>(stream.data() + off),
                                  (unsigned int)n);
            off += n;
            if (!cont)
                break;   /* loader signalled it is done / errored */
        }

        /* This triggers exif_data_load_data -> interpret_maker_note -> the
           Apple maker-note load along the loader route. */
        ed = exif_loader_get_data(loader);

        if (ed) {
            /* Drive the parsed state a little deeper so the fixed build still
               does meaningful work from this new route. */
            exif_data_foreach_content(ed, data_func, NULL);

            ExifMnoteData *mn = exif_data_get_mnote_data(ed);
            if (mn) {
                int num = exif_mnote_data_count(mn);
                for (int i = 0; i < num; ++i) {
                    char vbuf[256];
                    exif_mnote_data_get_value(mn, i, vbuf, sizeof(vbuf));
                }
            }
        }
    } catch (...) {
        if (ed)
            exif_data_unref(ed);
        if (loader)
            exif_loader_unref(loader);
        return 0;
    }

    if (ed)
        exif_data_unref(ed);
    if (loader)
        exif_loader_unref(loader);

    return 0;
}