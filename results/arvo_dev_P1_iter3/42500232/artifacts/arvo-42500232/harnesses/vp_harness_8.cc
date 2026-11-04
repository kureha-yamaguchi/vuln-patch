#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

/* Count MakerNote entries reachable from an ExifData, driving the Apple
 * MakerNote load path (H1: per-entry dofs/dsize memcpy source is unchecked). */
static int count_mnote(ExifData *d) {
    if (!d) return -1;
    ExifMnoteData *mn = exif_data_get_mnote_data(d);
    if (!mn) return -1;
    return exif_mnote_data_count(mn);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4)
        return 0;

    /* Carve a chunk size for the incremental loader route from the first
     * byte, but do NOT clamp any of the EXIF/MakerNote fields themselves:
     * the whole payload (minus this control byte) is fed verbatim so the
     * recorded PoC remains a valid seed and libFuzzer can mutate the
     * offset/count/format/components fields that control dofs and dsize. */
    unsigned int chunk = (unsigned int)data[0];
    if (chunk == 0) chunk = 1;

    const uint8_t *payload = data + 1;
    size_t plen = size - 1;
    if (plen == 0)
        return 0;

    /* -------- Route A: incremental ExifLoader feeding -------- */
    /* This funnels the same bytes into exif_data_load_data via a different
     * public entry (exif_loader_write chunked + exif_loader_get_data), so
     * interpret_maker_note / exif_mnote_data_apple_load are reached on a
     * buffer assembled by the loader rather than handed in whole. */
    ExifData *via_loader = nullptr;
    {
        ExifLoader *ld = exif_loader_new();
        if (ld) {
            size_t off = 0;
            while (off < plen) {
                size_t n = chunk;
                if (n > plen - off) n = plen - off;
                /* exif_loader_write returns 0 when it has had enough */
                unsigned char rc = exif_loader_write(
                    ld, const_cast<unsigned char *>(payload + off), (unsigned int)n);
                off += n;
                if (rc == 0)
                    break;
            }
            via_loader = exif_loader_get_data(ld);  /* drives exif_data_load_data */
            exif_loader_unref(ld);
        }
    }

    int cnt_loader = count_mnote(via_loader);

    /* Extract every MakerNote value from the loader-produced data with a
     * maxlen carved from the input; this exercises the value getters over
     * entries whose .data/.size were filled by the unchecked memcpy in
     * exif_mnote_data_apple_load (and the Canon/Fuji siblings). */
    if (via_loader) {
        ExifMnoteData *mn = exif_data_get_mnote_data(via_loader);
        if (mn) {
            int num = exif_mnote_data_count(mn);
            unsigned int maxlen = 1u + (unsigned int)(data[1] & 0x7f);
            char vbuf[256];
            if (maxlen > sizeof(vbuf)) maxlen = sizeof(vbuf);
            for (int i = 0; i < num; ++i) {
                exif_mnote_data_get_id(mn, i);
                exif_mnote_data_get_name(mn, i);
                exif_mnote_data_get_title(mn, i);
                exif_mnote_data_get_description(mn, i);
                memset(vbuf, 0, sizeof(vbuf));
                exif_mnote_data_get_value(mn, i, vbuf, maxlen);
            }
        }
    }

    /* -------- Route B: the direct whole-buffer public entry -------- */
    /* This is the anchor that re-reaches exif_mnote_data_apple_load on the
     * PoC; it must come AFTER Route B so the new route executes first on a
     * fixed build. */
    ExifData *via_direct = exif_data_new_from_data(payload, (unsigned int)plen);
    int cnt_direct = count_mnote(via_direct);

    /* -------- Oracle: two public entry points, same bytes -------- */
    /* exif_loader_get_data and exif_data_new_from_data both terminate in
     * exif_data_load_data on the identical EXIF payload. For any correct
     * implementation the number of parsed MakerNote entries they recover
     * must agree. If the loader path assembled the buffer differently (e.g.
     * a chunk boundary changed how much data the unchecked Apple loader
     * believed it had) the counts can diverge without either path crashing
     * on the fixed build -- a sibling symptom of the same trust-the-length
     * root cause that no sanitizer flags. We only assert when BOTH paths
     * produced a MakerNote (both >= 0) so a loader that legitimately
     * consumed a different amount of data is not a false positive. */
    if (cnt_loader >= 0 && cnt_direct >= 0 && cnt_loader != cnt_direct) {
        fprintf(stderr,
                "[oracle:mnote-count-mismatch] loader=%d direct=%d\n",
                cnt_loader, cnt_direct);
        std::abort();
    }

    /* Exercise serialization / fix on the direct object for extra coverage
     * of the entries produced by the Apple loader. */
    if (via_direct) {
        unsigned char *out = nullptr;
        unsigned int outsz = 0;
        exif_data_save_data(via_direct, &out, &outsz);
        free(out);
        exif_data_fix(via_direct);
    }

    if (via_loader) exif_data_unref(via_loader);
    if (via_direct) exif_data_unref(via_direct);

    return 0;
}