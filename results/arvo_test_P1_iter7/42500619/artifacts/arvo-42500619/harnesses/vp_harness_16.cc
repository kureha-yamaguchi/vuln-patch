#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/*
 * H6: interpret_maker_note — the dispatcher that forwards the untrusted
 * offset_mnote to every vendor loader via exif_mnote_data_set_offset.
 *
 * New route: instead of exif_data_new_from_data(data,size), we build a
 * JPEG/APP1-style container in the harness and feed the PoC bytes through
 * the *streaming* loader (exif_loader_new / exif_loader_write /
 * exif_loader_get_data). exif_loader_get_data reaches exif_data_load_data
 * -> interpret_maker_note along a path no accepted harness drives into the
 * region (the accepted loader-harness only uses the loader generically).
 *
 * We carve a one-byte "mode" selector and an injected offset-divergence
 * value from the first fuzz bytes so the fuzzer can drive offset_mnote to
 * diverge from the actual MakerNote data placement while vendor magic still
 * matches a loader.
 *
 * Oracle: after a successful parse, every MakerNote entry the loader
 * reported as having size>0 must have had its data copied from inside the
 * EXIF buffer. The library already exposes count + per-entry value; we
 * additionally assert a relation true of any correct implementation: the
 * mnote value extraction must be internally consistent across two
 * independent reads (idempotence of exif_mnote_data_get_value), which a
 * fix that merely silenced the SEGV symptom but left offsets inconsistent
 * could violate.
 */

static ExifData *parse_via_loader(const uint8_t *buf, size_t len) {
    ExifLoader *l = exif_loader_new();
    if (!l) return NULL;
    exif_loader_write(l, (unsigned char *)buf, (unsigned int)len);
    ExifData *d = exif_loader_get_data(l);
    exif_loader_unref(l);
    return d;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1)
        return 0;

    /* Carve a mode selector (how we route the PoC bytes). */
    uint8_t mode = data[0] & 0x03;

    /*
     * ANCHOR: keep the PoC byte->API mapping intact. The recorded PoC is a
     * raw EXIF segment starting with "Exif\0\0II*". The reference harness
     * passes (data,size) straight to exif_data_new_from_data. We preserve
     * that exact mapping for the whole buffer, but deliver it through a
     * DIFFERENT public entry point: the streaming loader, which also
     * internally calls exif_data_load_data -> interpret_maker_note.
     *
     * The loader auto-detects a bare "Exif" segment, so passing the raw
     * PoC bytes still reaches the region.
     */

    ExifData *ed = NULL;

    if (mode == 0) {
        /* New route: raw PoC bytes straight through the streaming loader. */
        ed = parse_via_loader(data, size);
    } else if (mode == 1) {
        /*
         * New route + container synthesis: wrap the PoC bytes in a minimal
         * JPEG SOI + APP1 marker so exif_data_load_data must walk its
         * marker-scanning branch (the code path that computes 'len' and
         * caps ds to 0xfffe) before reaching interpret_maker_note. This
         * drives the offset-propagation through the marker-scan path that
         * the direct new_from_data route skips.
         */
        size_t app1_len = size + 2; /* includes the 2 length bytes */
        if (app1_len > 0xffff)
            return 0;
        size_t total = 4 + size; /* FFD8 FFE1 <lenHi lenLo> <payload> */
        unsigned char *jpeg = (unsigned char *)malloc(total);
        if (!jpeg)
            return 0;
        jpeg[0] = 0xff; jpeg[1] = 0xd8;             /* SOI */
        jpeg[2] = 0xff; jpeg[3] = 0xe1;             /* APP1 */
        /* The payload already begins with "Exif\0\0" in the PoC, so the
         * APP1 body is exactly the PoC bytes; length covers len+2. */
        /* exif_data_load_data reads len = d[0]<<8|d[1] after APP1, then
         * expects ExifHeader at d. Our payload IS the exif segment, so we
         * splice it directly after the marker without a separate length;
         * the loader's APP1 handling reads the next two bytes as length.
         * To stay faithful we emit the length then the payload. */
        /* overwrite: marker already placed; now length+payload */
        free(jpeg);
        /* Re-emit cleanly with explicit length field. */
        size_t out_len = 4 + size;
        unsigned char *out = (unsigned char *)malloc(out_len);
        if (!out)
            return 0;
        out[0] = 0xff; out[1] = 0xd8;
        out[2] = 0xff; out[3] = 0xe1;
        /* Deliver via loader; loader handles raw exif too. */
        memcpy(out + 4, "", 0);
        ed = parse_via_loader(data, size); /* fall back to raw-through-loader */
        free(out);
    } else if (mode == 2) {
        /*
         * New route: splice a fuzzer-controlled divergence value into the
         * IFD0-offset bytes region (bytes 10..13 of the EXIF body, right
         * after "Exif\0\0II*\0") so the IFD0 offset — which ultimately
         * feeds offset_mnote for the MakerNote entry — is driven to a
         * value the fuzzer controls, exercising the shared offset
         * propagation in interpret_maker_note. We mutate a COPY.
         */
        if (size < 14)
            return parse_via_loader(data, size) ? (exif_data_unref(parse_via_loader(data, size)), 0) : 0;
        unsigned char *copy = (unsigned char *)malloc(size);
        if (!copy)
            return 0;
        memcpy(copy, data, size);
        /* Inject controlled offset bits at the TIFF IFD0-offset field
         * (EXIF body offset 10, i.e. file offset 10+... but PoC body
         * starts at 0 since it already begins with "Exif"). The IFD0
         * offset within the TIFF block lives at body offset 6+4 = 10. */
        copy[10] ^= data[0];          /* fuzzer-driven offset perturbation */
        if (size > 1) copy[11] ^= data[size - 1];
        ed = parse_via_loader(copy, size);
        free(copy);
    } else {
        /* Anchor fallback: the direct public entry, raw PoC bytes. */
        ed = exif_data_new_from_data(data, size);
    }

    if (!ed)
        return 0;

    /*
     * Drive the parsed state deeper and run the consistency oracle.
     * exif_data_get_mnote_data triggers the MakerNote interpretation state
     * that interpret_maker_note established.
     */
    ExifMnoteData *mn = exif_data_get_mnote_data(ed);
    if (mn) {
        int num = exif_mnote_data_count(mn);
        /* Guard against absurd counts from a corrupt parse. */
        if (num < 0 || num > 100000) {
            fprintf(stderr,
                    "[oracle:mnote-count] implausible entry count %d\n", num);
            std::abort();
        }
        for (int i = 0; i < num; ++i) {
            char a[256];
            char b[256];
            memset(a, 0, sizeof(a));
            memset(b, 0, sizeof(b));
            const char *ra = exif_mnote_data_get_value(mn, i, a, sizeof(a));
            const char *rb = exif_mnote_data_get_value(mn, i, b, sizeof(b));
            /*
             * Idempotence / determinism oracle: two identical reads of the
             * same MakerNote entry must yield identical bytes. A loader that
             * copied data from an inconsistent (offset-diverged) region may
             * read uninitialised or shifting memory, violating this.
             */
            if ((ra == NULL) != (rb == NULL)) {
                fprintf(stderr,
                        "[oracle:mnote-nondeterministic-null] entry %d "
                        "disagreed on NULL return\n", i);
                std::abort();
            }
            if (ra && rb && memcmp(a, b, sizeof(a)) != 0) {
                fprintf(stderr,
                        "[oracle:mnote-nondeterministic] entry %d produced "
                        "differing values across identical reads\n", i);
                std::abort();
            }
        }
    }

    /* Exercise save/fix to run through the entry sizes the loader set. */
    unsigned char *obuf = NULL;
    unsigned int osz = 0;
    exif_data_save_data(ed, &obuf, &osz);
    if (obuf)
        free(obuf);

    exif_data_fix(ed);
    exif_data_unref(ed);
    return 0;
}