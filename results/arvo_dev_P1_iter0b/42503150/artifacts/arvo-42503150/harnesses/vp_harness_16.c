#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the Type1 CharStrings SEGV originally hit through
 * ImageMagick's TTF coder -> GetTypeMetrics -> RenderFreetype -> FT_Open_Face
 * -> parse_charstrings.
 *
 * The root cause is a Type1 font parser (FreeType t1load.c parse_charstrings)
 * trusting an attacker-controlled count/size field in the /CharStrings dict
 * ("/CharStrings N dict dup begin" where N drives an allocation/copy), then
 * copying/indexing based on that number. The PoC is a bare PFB/PFA-ish Type1
 * font fragment:  "%!PS-AdobeFont\n/Private/CharStrings 2/ 4333".
 *
 * The already-covered path reached parse_charstrings via GetTypeMetrics /
 * RenderMVGContent (DrawImage of a TTF-generated MVG primitive). To add new
 * evidence we drive the SAME font-bytes shape through a DIFFERENT public entry
 * point and call sequence into the SAME region:
 *
 *   - Register the fuzzed bytes as an explicit Type1 font ("font @mem:...")
 *     and render text with AnnotateImage, which calls RenderType ->
 *     RenderFreetype -> FT_Open_Face -> parse_charstrings with a path the
 *     TTF coder route does not exercise (text layout + glyph rendering, not
 *     just metrics).
 *   - Also exercise GetMultilineTypeMetrics, a route-in sibling of
 *     GetTypeMetrics that walks the same RenderType path with multiline
 *     splitting.
 *
 * This makes the font bytes flow directly as a user-supplied font file
 * (draw_info->font = "@<tmpfile>") instead of being an image ImageMagick
 * decodes, so the innermost parse_charstrings frame is reached along a
 * different stack. A metamorphic oracle also checks that the two metrics
 * entry points agree on a trivially-true invariant where both succeed.
 */

#include <MagickCore/MagickCore.h>

static int g_init = 0;

static void ensure_init(void)
{
    if (!g_init) {
        MagickCoreGenesis("fuzz", MagickFalse);
        g_init = 1;
    }
}

/* Write the fuzzed bytes to a unique temp file and return its path (malloc'd). */
static char *write_font_file(const uint8_t *data, size_t size)
{
    char template[] = "/tmp/fuzzfontXXXXXX";
    int fd = mkstemp(template);
    if (fd < 0)
        return NULL;
    size_t off = 0;
    while (off < size) {
        ssize_t w = write(fd, data + off, size - off);
        if (w <= 0)
            break;
        off += (size_t) w;
    }
    close(fd);
    char *path = (char *) malloc(sizeof(template));
    if (!path) {
        remove(template);
        return NULL;
    }
    memcpy(path, template, sizeof(template));
    return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8 || size > (1u << 20))
        return 0;

    ensure_init();

    char *font_path = write_font_file(data, size);
    if (!font_path)
        return 0;

    ExceptionInfo *exception = AcquireExceptionInfo();

    /* Create a small canvas to render/annotate onto. */
    ImageInfo *image_info = AcquireImageInfo();
    Image *image = NULL;
    {
        Image *tmp = AcquireImage(image_info, exception);
        if (tmp != (Image *) NULL) {
            if (SetImageExtent(tmp, 64, 32, exception) != MagickFalse)
                image = tmp;
            else
                tmp = DestroyImage(tmp);
        }
    }

    if (image != (Image *) NULL) {
        /* Build a DrawInfo whose font points directly at the fuzzed font
           file via the '@'-prefix mechanism RenderFreetype honours. */
        DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
        if (draw_info != (DrawInfo *) NULL) {
            size_t plen = strlen(font_path);
            char *fontref = (char *) malloc(plen + 2);
            if (fontref) {
                fontref[0] = '@';
                memcpy(fontref + 1, font_path, plen + 1);
                CloneString(&draw_info->font, fontref);
                free(fontref);
            }
            CloneString(&draw_info->text, "Ag");
            draw_info->pointsize = 12.0;

            /* --- Route A: metrics via GetTypeMetrics (single line). --- */
            TypeMetric metric_single;
            memset(&metric_single, 0, sizeof(metric_single));
            MagickBooleanType ok_single =
                GetTypeMetrics(image, draw_info, &metric_single, exception);

            /* --- Route B: metrics via GetMultilineTypeMetrics. ---
               Same RenderType call graph, different route-in. */
            TypeMetric metric_multi;
            memset(&metric_multi, 0, sizeof(metric_multi));
            MagickBooleanType ok_multi =
                GetMultilineTypeMetrics(image, draw_info, &metric_multi,
                    exception);

            /* Metamorphic oracle: for a single-line text, the multiline
               metrics must bound the single-line metrics. A correct
               implementation computing multiline from per-line GetTypeMetrics
               cannot report a smaller total height than one line of the same
               text. Only assert where BOTH succeeded (library accepted the
               font) and single-line produced a sane positive height. */
            if (ok_single != MagickFalse && ok_multi != MagickFalse) {
                double hs = metric_single.height;
                double hm = metric_multi.height;
                if (hs > 0.0 && hm > 0.0) {
                    /* Allow generous slack for rounding/leading differences. */
                    if (hm + 1.0 < hs) {
                        fprintf(stderr,
                            "[oracle:multiline-height] multiline height %g < "
                            "single-line height %g for same one-line text\n",
                            hm, hs);
                        abort();
                    }
                }
            }

            /* --- Route C: actually render the glyphs via AnnotateImage. ---
               This drives RenderType -> RenderFreetype -> DrawImage of the
               traced outline, a deeper use of the parsed Type1 charstrings
               than metrics-only, so the parse_charstrings frame (if reached)
               is on a distinct stack from the TTF-coder path. */
            DrawInfo *annot = CloneDrawInfo(image_info, draw_info);
            if (annot != (DrawInfo *) NULL) {
                CloneString(&annot->geometry, "+4+16");
                (void) AnnotateImage(image, annot, exception);
                annot = DestroyDrawInfo(annot);
            }

            draw_info = DestroyDrawInfo(draw_info);
        }
        image = DestroyImage(image);
    }

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    remove(font_path);
    free(font_path);
    return 0;
}