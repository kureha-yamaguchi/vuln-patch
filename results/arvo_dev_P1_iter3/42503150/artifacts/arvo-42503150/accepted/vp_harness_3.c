#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/* ImageMagick public API */
#include <MagickCore/MagickCore.h>

/*
 * H4: ReadTTFImage route.
 *
 * ReadTTFImage treats the blob as a glyph font file, opens it via FreeType
 * (FT_Open_Face), and renders text with DrawImage. The Type1 '/CharStrings N'
 * count read by parse_charstrings is trusted without validating it against the
 * actual remaining font data. Here we drive the fuzzed bytes into the TTF coder
 * by labelling the blob magick='TTF', so ReadImage dispatches to ReadTTFImage,
 * which opens the supplied font bytes and renders -- reaching
 * FT_Open_Face -> T1_Open_Face -> parse_dict -> parse_charstrings along a path
 * no existing harness takes (BlobToImage with TTF magick, not GetTypeMetrics/
 * AnnotateImage on a face directly).
 *
 * The controlling field (the integer after '/CharStrings') is left entirely to
 * the fuzzer: the PoC bytes flow unmodified through the blob, so mutation of the
 * count and of the total font length is unconstrained.
 */

static int initialized = 0;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!initialized) {
        MagickCoreGenesis((char *) NULL, MagickFalse);
        initialized = 1;
    }

    if (size == 0)
        return 0;

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();

    /*
     * Force the TTF/Type1 coder by setting the magick explicitly. ReadImage
     * uses image_info->magick (via SetImageInfo / the blob_info->magick path
     * inside BlobToImage) to pick ReadTTFImage, which then interprets the blob
     * as a glyph font and feeds it to FreeType's Type1 loader.
     */
    (void) CopyMagickString(image_info->magick, "TTF", MagickPathExtent);
    (void) CopyMagickString(image_info->filename, "fuzz.ttf", MagickPathExtent);

    /*
     * Pass the raw fuzz bytes verbatim as the blob -- same bytes-to-API mapping
     * as the reference target hands liblzma its input: no length prefix, no
     * re-encoding. The recorded Type1 PoC therefore remains a valid seed.
     */
    Image *image = BlobToImage(image_info, data, size, exception);

    if (image != (Image *) NULL)
        image = DestroyImageList(image);

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    return 0;
}