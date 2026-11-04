#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <libexif/exif-data.h>
#include <libexif/exif-loader.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /*
     * NEW ROUTE: drive the PoC bytes into exif_data_load_data via the
     * streaming loader (exif_loader_write fed in small chunks, then
     * exif_loader_get_data), rather than the direct exif_data_new_from_data
     * path the accepted harnesses walk. The loader's state machine assembles
     * the same attacker-controlled TIFF/IFD offset chain and hands it to
     * exif_data_load_data -> exif_get_short -> exif_get_sshort. The IFD0
     * offset, entry count n and IFD1 offset-long are all owned by the fuzz
     * bytes exactly as in the recorded PoC (no re-encoding).
     */

    ExifData *via_loader = NULL;
    {
        ExifLoader *loader = exif_loader_new();
        if (loader) {
            /* Feed the raw bytes in small chunks to exercise the streaming
               state machine's offset/length accounting on its way into
               exif_data_load_data. Chunk size derived from the first byte so
               the fuzzer can vary the fragmentation boundaries. */
            size_t chunk = (size_t)(data[0] & 0x3f) + 1; /* 1..64 */
            size_t pos = 0;
            while (pos < size) {
                size_t n = size - pos;
                if (n > chunk) n = chunk;
                /* exif_loader_write returns 0 when it has all it needs */
                if (exif_loader_write(loader, (unsigned char *)(data + pos),
                                      (unsigned int)n) == 0)
                    break;
                pos += n;
            }
            via_loader = exif_loader_get_data(loader);
            exif_loader_unref(loader);
        }
    }

    /*
     * Second, independent parse of the SAME bytes through the direct
     * entry point, so we have two library-produced results to compare.
     */
    ExifData *via_direct = exif_data_new_from_data(data, (unsigned int)size);

    /*
     * METAMORPHIC ORACLE:
     * Both parses consumed identical input bytes. For any correct
     * implementation, if both the loader path and the direct path
     * successfully produced an ExifData from the same EXIF stream, the
     * decoded TIFF byte order must agree. The loader only prepends/strips
     * framing (JPEG/APP1) around the same EXIF payload, so the byte-order
     * marker it ultimately hands to exif_data_load_data is the same one the
     * direct path reads. A disagreement means one path mis-located the
     * byte-order field relative to the buffer bounds -- the exact kind of
     * offset/bounds confusion this region's bug stems from.
     *
     * Guard: only assert when BOTH paths produced data AND the raw bytes
     * begin with the bare EXIF header (so the loader isn't legitimately
     * seeing a different framing that changes which bytes are the payload).
     */
    static const unsigned char ExifHdr[6] = {'E','x','i','f',0,0};
    if (via_loader && via_direct &&
        size >= 6 && memcmp(data, ExifHdr, 6) == 0) {
        ExifByteOrder bo_loader = exif_data_get_byte_order(via_loader);
        ExifByteOrder bo_direct = exif_data_get_byte_order(via_direct);
        if (bo_loader != bo_direct) {
            fprintf(stderr,
                "[oracle:byteorder-mismatch] loader=%d direct=%d for "
                "identical EXIF-header-prefixed input\n",
                (int)bo_loader, (int)bo_direct);
            std::abort();
        }
    }

    /* Exercise the maker-note / content walk on the loader-produced data so
       the new route actually drives the parsed state deeper, matching how
       the fixed build would continue past the (now-absent) crash site. */
    if (via_loader) {
        exif_data_get_mnote_data(via_loader);
        exif_data_fix(via_loader);
        exif_data_unref(via_loader);
    }
    if (via_direct) {
        exif_data_unref(via_direct);
    }

    return 0;
}