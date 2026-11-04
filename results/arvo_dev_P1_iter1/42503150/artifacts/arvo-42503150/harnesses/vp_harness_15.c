#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * Root-cause probe for the Type1 CharStrings SEGV reached via FreeType's
 * parse_charstrings (t1load.c). The crash fires inside FT_Open_Face when a
 * malformed Type1 ("%!PS-AdobeFont ... /CharStrings N") font is loaded while
 * ImageMagick renders text. The already-walked path is:
 *   BlobToImage -> ReadImage -> ReadTTFImage -> DrawImage -> RenderMVGContent
 *   -> GetTypeMetrics -> RenderType -> RenderFreetype -> FT_Open_Face
 *
 * To add NEW evidence we do NOT replay that BlobToImage path. Instead we:
 *   1. Materialise the fuzzed Type1 bytes as a real on-disk font file.
 *   2. Drive the SAME malformed font through DIFFERENT public entry points
 *      of the touched region that were NOT previously covered:
 *        - GetMultilineTypeMetrics (annotate.c route-in)
 *        - AnnotateImage          (annotate.c route-in)
 *        - FormatMagickCaption    (annotate.c route-in)
 *      each of which funnels into RenderType -> RenderFreetype -> FT_Open_Face
 *      along a stack that differs from the GetTypeMetrics/RenderMVGContent one.
 *   3. Add a metamorphic oracle on GetTypeMetrics vs GetMultilineTypeMetrics:
 *      for a single-line text the two must agree on the text width; a
 *      disagreement that survives both calls (no crash) signals a logic fault
 *      no sanitizer would catch.
 *
 * The (data,size) bytes are passed verbatim as the font file contents — the
 * same bytes-to-API mapping the recorded PoC needs (it is a Type1 font).
 */

static char g_font_path[] = "/tmp/t1_fuzz_font_XXXXXX";
static int  g_inited = 0;

static void ensure_magick(void)
{
    if (!g_inited) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > (1u << 20))
        return 0;

    ensure_magick();

    /* Write the fuzzed font bytes to a real temp file so FT_Open_Face can
       open it by pathname (draw_info->font => FT_OPEN_PATHNAME). */
    char path[sizeof(g_font_path)];
    memcpy(path, g_font_path, sizeof(g_font_path));
    int fd = mkstemp(path);
    if (fd < 0)
        return 0;

    {
        size_t off = 0;
        while (off < size) {
            ssize_t w = write(fd, data + off, size - off);
            if (w <= 0) break;
            off += (size_t) w;
        }
    }
    close(fd);

    ExceptionInfo *exception = AcquireExceptionInfo();

    /* A small canvas image to render onto / measure against. */
    ImageInfo *image_info = AcquireImageInfo();
    Image *image = NULL;
    {
        /* Build a tiny blank image directly. */
        (void) CopyMagickString(image_info->filename, "xc:white", MagickPathExtent);
        image = ReadImage(image_info, exception);
    }
    if (image == (Image *) NULL) {
        /* Fall back: synthesize via a simple constant image. */
        image_info = DestroyImageInfo(image_info);
        exception = DestroyExceptionInfo(exception);
        (void) remove(path);
        return 0;
    }

    /* Draw info whose font is the fuzzed Type1 file. This is the key: text
       rendering will call FT_Open_Face on our malformed font. */
    DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
    if (draw_info != (DrawInfo *) NULL) {
        (void) CloneString(&draw_info->font, path);
        (void) CloneString(&draw_info->text, "Ag");
        draw_info->pointsize = 12.0;

        /* ---- Entry point A: GetMultilineTypeMetrics (NOT previously covered)
           funnels into RenderType -> RenderFreetype -> FT_Open_Face along a
           different stack than the recorded GetTypeMetrics/RenderMVGContent. */
        TypeMetric m_multi;
        memset(&m_multi, 0, sizeof(m_multi));
        MagickBooleanType ok_multi =
            GetMultilineTypeMetrics(image, draw_info, &m_multi, exception);

        /* ---- Entry point B: GetTypeMetrics (single-line) on the same font.
           Used both as another route and as the oracle reference. */
        TypeMetric m_single;
        memset(&m_single, 0, sizeof(m_single));
        MagickBooleanType ok_single =
            GetTypeMetrics(image, draw_info, &m_single, exception);

        /* ---- Metamorphic oracle: for a single-line text with no embedded
           newline, GetMultilineTypeMetrics must behave like GetTypeMetrics for
           the measured text width. A surviving disagreement (both succeeded,
           no crash) exposes a logic fault no sanitizer reports. */
        if (ok_multi != MagickFalse && ok_single != MagickFalse) {
            double wm = m_multi.width;
            double ws = m_single.width;
            double tol = 1.0 + 0.01 * (ws < 0 ? -ws : ws);
            double diff = wm - ws;
            if (diff < 0) diff = -diff;
            /* single-line "Ag" has no newline => widths must match closely */
            if (diff > tol) {
                fprintf(stderr,
                    "[oracle:multiline-vs-single-width] "
                    "GetMultilineTypeMetrics width=%g disagrees with "
                    "GetTypeMetrics width=%g (single-line text)\n", wm, ws);
                abort();
            }
            /* Heights must be positive and finite if rendering claimed success. */
            if (!(m_single.ascent - m_single.descent >= 0.0) ||
                m_single.ascent != m_single.ascent /* NaN */) {
                fprintf(stderr,
                    "[oracle:degenerate-metrics] ascent=%g descent=%g from "
                    "successful GetTypeMetrics\n",
                    m_single.ascent, m_single.descent);
                abort();
            }
        }

        /* ---- Entry point C: AnnotateImage — yet another route into
           RenderType/RenderFreetype with a distinct caller frame. */
        {
            DrawInfo *anno = CloneDrawInfo(image_info, draw_info);
            if (anno != (DrawInfo *) NULL) {
                (void) CloneString(&anno->text, "Ag");
                (void) CloneString(&anno->geometry, "+10+20");
                (void) AnnotateImage(image, anno, exception);
                anno = DestroyDrawInfo(anno);
            }
        }

        /* ---- Entry point D: FormatMagickCaption — wraps text using the same
           font metrics machinery. */
        {
            DrawInfo *cap = CloneDrawInfo(image_info, draw_info);
            if (cap != (DrawInfo *) NULL) {
                char *caption = (char *) NULL;
                (void) CloneString(&caption, "Ag Ag Ag");
                TypeMetric cm;
                memset(&cm, 0, sizeof(cm));
                (void) FormatMagickCaption(image, cap, MagickTrue, &cm,
                                           &caption, exception);
                if (caption != (char *) NULL)
                    caption = DestroyString(caption);
                cap = DestroyDrawInfo(cap);
            }
        }

        draw_info = DestroyDrawInfo(draw_info);
    }

    image = DestroyImage(image);
    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    (void) remove(path);
    return 0;
}