#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

/*
 * H4: T1_Open_Face sibling route.
 *
 * Root cause: parse_charstrings / T1_Open_Face trust the CharStrings count
 * token from the Type1 dictionary without validating it against the real
 * remaining bytes in the font blob. We synthesise a Type1 PFA font whose
 * declared CharStrings count (and the per-entry RD binary lengths) are
 * carved from the fuzz bytes and left completely unbounded, while the actual
 * entry bytes are truncated.
 *
 * Route: AnnotateImage -> RenderType -> RenderFreetype -> FT_Open_Face ->
 *        T1_Face_Init -> T1_Open_Face -> parse_dict -> t1_load_keyword ->
 *        parse_charstrings
 *
 * AnnotateImage is an uncovered public entry point (accepted harnesses use
 * GetTypeMetrics / GetMultilineTypeMetrics / BlobToImage); the font is placed
 * in a temp file and referenced through draw_info->font so FreeType opens it
 * via FT_OPEN_PATHNAME, exercising the full open/parse chain.
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized) {
        MagickCoreGenesis("fuzz", MagickFalse);
        initialized = 1;
    }

    if (size < 8)
        return 0;

    /* Carve controlling fields from the fuzz bytes. */
    /* Declared CharStrings count -- wildly larger than any real entries. */
    unsigned long cs_count =
        ((unsigned long)data[0] << 8) | (unsigned long)data[1];
    /* Declared Subrs count (H2-adjacent, but drives the same parse_dict). */
    unsigned long subr_count =
        ((unsigned long)data[2] << 8) | (unsigned long)data[3];
    /* Per-entry RD binary length token -- unbounded on purpose. */
    unsigned long rd_len =
        ((unsigned long)data[4] << 24) | ((unsigned long)data[5] << 16) |
        ((unsigned long)data[6] << 8)  | (unsigned long)data[7];

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /* Build the Type1 PFA font in memory.  Fixed magic/header makes the
       library take the Type1 branch; the count/length fields are the fuzzed
       values that violate the "count fits the stream" assumption. */
    char header[512];
    int hlen = snprintf(header, sizeof(header),
        "%%!PS-AdobeFont-1.0: FuzzFont 1.0\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n"
        "/FontName /FuzzFont def\n"
        "/Encoding 256 array\n"
        "0 1 255 {1 index exch /.notdef put} for\n"
        "readonly def\n"
        "currentdict end\n"
        "currentfile eexec\n"
        "dup /Private 10 dict dup begin\n"
        "/Subrs %lu array\n"
        "/CharStrings %lu dict dup begin\n"
        "/a %lu RD ",
        subr_count, cs_count, rd_len);

    if (hlen < 0)
        return 0;

    size_t total = (size_t)hlen + payload_len + 64;
    char *font = (char *)malloc(total);
    if (font == (char *)NULL)
        return 0;

    size_t off = 0;
    memcpy(font + off, header, (size_t)hlen);
    off += (size_t)hlen;

    /* Truncated binary entry: we only append whatever fuzz payload we have,
       which is (deliberately) far fewer than rd_len bytes. */
    if (payload_len > 0) {
        memcpy(font + off, payload, payload_len);
        off += payload_len;
    }

    /* A small trailing fragment -- intentionally NOT closing the dict with
       the full declared number of entries. */
    const char *tail = " ND\nend\nend\n";
    size_t tlen = strlen(tail);
    memcpy(font + off, tail, tlen);
    off += tlen;

    /* Write the font blob to a unique temp file so FreeType can open it by
       pathname (the FT_OPEN_PATHNAME route used by RenderFreetype). */
    char path[] = "/tmp/fuzzt1XXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) {
        free(font);
        return 0;
    }
    {
        size_t written = 0;
        while (written < off) {
            ssize_t w = write(fd, font + written, off - written);
            if (w <= 0)
                break;
            written += (size_t)w;
        }
    }
    close(fd);
    free(font);

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    /* A tiny canvas to annotate onto. */
    CopyMagickString(image_info->filename, "xc:white", MagickPathExtent);
    Image *image = ReadImage(image_info, exception);
    if (image == (Image *) NULL) {
        image = AcquireImage(image_info, exception);
        if (image != (Image *) NULL) {
            image->columns = 64;
            image->rows = 64;
        }
    }

    if (image != (Image *) NULL) {
        DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
        if (draw_info != (DrawInfo *) NULL) {
            /* Point the renderer at our attacker-controlled Type1 font. */
            (void) CloneString(&draw_info->font, path);
            (void) CloneString(&draw_info->text, "Ag");
            draw_info->pointsize = 12.0;

            /* NEW ROUTE: AnnotateImage -> RenderType -> RenderFreetype ->
               FT_Open_Face -> T1_Open_Face -> parse_charstrings. */
            (void) AnnotateImage(image, draw_info, exception);

            /* Also drive the metrics path on the same parsed font to widen
               the route coverage within the same region. */
            TypeMetric metrics;
            (void) memset(&metrics, 0, sizeof(metrics));
            (void) GetTypeMetrics(image, draw_info, &metrics, exception);

            draw_info = DestroyDrawInfo(draw_info);
        }
        image = DestroyImageList(image);
    }

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) remove(path);
    return 0;
}