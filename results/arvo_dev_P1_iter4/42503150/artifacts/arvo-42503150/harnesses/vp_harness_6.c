#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "MagickCore/MagickCore.h"

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4)
        return 0;
    if (size > (1u << 20))
        return 0;

    if (!initialized) {
        MagickCoreGenesis("fuzz", MagickFalse);
        initialized = 1;
    }

    /*
     * H7 route: RenderMVGContent referencing a Type 1 font.
     *
     * The fuzz bytes ARE the Type 1 font blob (same bytes-to-API mapping as the
     * recorded PoC: a '%!PS-AdobeFont' PFA with /Private/CharStrings <count>).
     * RenderFreetype opens the font by pathname (draw_info->font starting with
     * '@'), so the font must live on disk. We write the fuzz bytes to a temp
     * file, then construct an MVG script that selects that font and requests a
     * 'text' primitive. BlobToImage(magick="MVG") -> ReadImage -> RenderMVGContent
     * which parses the 'font @...' / 'text' primitives and calls GetTypeMetrics
     * -> RenderType -> RenderFreetype -> FT_Open_Face -> parse_charstrings.
     *
     * The controlling field (the CharStrings count token) is entirely owned by
     * the fuzzer: we do not clamp or rewrite the font bytes.
     */

    /* Write the fuzz bytes (the attacker-controlled Type1 font) to a temp file. */
    char fontpath[] = "/tmp/fuzz_t1_XXXXXX";
    int fd = mkstemp(fontpath);
    if (fd < 0)
        return 0;

    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0) {
                close(fd);
                unlink(fontpath);
                return 0;
            }
            off += (size_t) w;
        }
    }
    close(fd);

    /* Build an MVG document referencing the font via '@<path>'. */
    char *mvg = (char *) malloc(sizeof(fontpath) + 256);
    if (mvg == (char *) NULL) {
        unlink(fontpath);
        return 0;
    }

    int n = snprintf(mvg, sizeof(fontpath) + 256,
        "push graphic-context\n"
        "viewbox 0 0 64 64\n"
        "font-size 18\n"
        "font @%s\n"
        "text 0,20 \"Ag\"\n"
        "pop graphic-context\n",
        fontpath);
    if (n <= 0) {
        free(mvg);
        unlink(fontpath);
        return 0;
    }

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    /* Force the MVG coder regardless of the blob's leading bytes. */
    (void) CopyMagickString(image_info->magick, "MVG", MagickPathExtent);
    (void) CopyMagickString(image_info->filename, "fuzz.mvg", MagickPathExtent);

    Image *image = BlobToImage(image_info, mvg, (size_t) n, exception);
    if (image != (Image *) NULL)
        image = DestroyImageList(image);

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    free(mvg);
    unlink(fontpath);

    return 0;
}