#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <MagickCore/MagickCore.h>

/*
 * Root cause under test:
 *   RenderFreetype() takes draw_info->font and hands it straight to
 *   FT_Open_Face().  A malformed Type1 font (e.g. a /Private/CharStrings
 *   dict with a bogus count, as in the recorded PoC) drives FreeType into
 *   parse_charstrings() where it SEGVs.  ImageMagick never validates the
 *   font before use, so ANY public API that ends up computing type metrics
 *   or rendering text with an attacker-controlled font reaches the same
 *   crash.
 *
 * Anchor: the fuzz bytes ARE the font file (same "bytes-are-the-font"
 *         mapping the PoC was shaped for).
 * Explore: drive several distinct public text APIs that all funnel through
 *          RenderType -> RenderFreetype -> FT_Open_Face.
 */

static int g_initialized = 0;

static void ensure_init(void)
{
	if (!g_initialized) {
		MagickCoreGenesis((char *) NULL, MagickFalse);
		g_initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 4 || size > (1u << 20))
		return 0;

	ensure_init();

	/* Write the fuzz bytes verbatim to a temp file; this file becomes the
	   font that RenderFreetype opens via FT_Open_Face. */
	char font_path[] = "/tmp/t1fuzz_XXXXXX";
	int fd = mkstemp(font_path);
	if (fd < 0)
		return 0;

	size_t off = 0;
	while (off < size) {
		ssize_t w = write(fd, data + off, size - off);
		if (w <= 0)
			break;
		off += (size_t) w;
	}
	close(fd);
	if (off != size) {
		unlink(font_path);
		return 0;
	}

	ExceptionInfo *exception = AcquireExceptionInfo();

	/* A small canvas to render/annotate onto. */
	ImageInfo *image_info = AcquireImageInfo();
	Image *image = NULL;
	{
		ImageInfo *ci = CloneImageInfo(image_info);
		(void) CopyMagickString(ci->filename, "xc:white", MagickPathExtent);
		ci->rows = 32;
		ci->columns = 64;
		image = ReadImage(ci, exception);
		ci = DestroyImageInfo(ci);
	}
	if (image == (Image *) NULL) {
		/* Fallback: construct a blank canvas directly. */
		image_info->rows = 32;
		image_info->columns = 64;
		image = AcquireImage(image_info, exception);
		if (image != (Image *) NULL) {
			image->rows = 32;
			image->columns = 64;
			(void) SetImageExtent(image, 64, 32, exception);
		}
	}
	if (image == (Image *) NULL) {
		image_info = DestroyImageInfo(image_info);
		exception = DestroyExceptionInfo(exception);
		unlink(font_path);
		return 0;
	}

	/* ---- Path 1: GetTypeMetrics (direct crash-frame caller) ---- */
	{
		DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
		if (draw_info != (DrawInfo *) NULL) {
			(void) CloneString(&draw_info->font, font_path);
			(void) CloneString(&draw_info->text, "Ag");
			TypeMetric metrics;
			(void) memset(&metrics, 0, sizeof(metrics));
			(void) GetTypeMetrics(image, draw_info, &metrics, exception);
			draw_info = DestroyDrawInfo(draw_info);
		}
	}

	/* ---- Path 2: GetMultilineTypeMetrics (sibling route-in) ---- */
	{
		DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
		if (draw_info != (DrawInfo *) NULL) {
			(void) CloneString(&draw_info->font, font_path);
			(void) CloneString(&draw_info->text, "Ab\ncd");
			TypeMetric metrics;
			(void) memset(&metrics, 0, sizeof(metrics));
			(void) GetMultilineTypeMetrics(image, draw_info, &metrics,
				exception);
			draw_info = DestroyDrawInfo(draw_info);
		}
	}

	/* ---- Path 3: AnnotateImage (renders rather than measures) ---- */
	{
		DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
		if (draw_info != (DrawInfo *) NULL) {
			(void) CloneString(&draw_info->font, font_path);
			(void) CloneString(&draw_info->text, "Test");
			(void) CloneString(&draw_info->geometry, "+2+16");
			(void) AnnotateImage(image, draw_info, exception);
			draw_info = DestroyDrawInfo(draw_info);
		}
	}

	/* ---- Path 4: DrawImage with MVG text (RenderMVGContent ->
	         GetTypeMetrics -> RenderFreetype), the exact chain from the
	         crash stack frames #10/#11. ---- */
	{
		DrawInfo *draw_info = CloneDrawInfo(image_info, (DrawInfo *) NULL);
		if (draw_info != (DrawInfo *) NULL) {
			char mvg[MagickPathExtent];
			(void) CloneString(&draw_info->font, font_path);
			(void) FormatLocaleString(mvg, MagickPathExtent,
				"push graphic-context\n"
				"font '%s'\n"
				"font-size 12\n"
				"text 2,16 'Metamorphic'\n"
				"pop graphic-context", font_path);
			(void) CloneString(&draw_info->primitive, mvg);
			(void) DrawImage(image, draw_info, exception);
			draw_info = DestroyDrawInfo(draw_info);
		}
	}

	image = DestroyImage(image);
	image_info = DestroyImageInfo(image_info);
	exception = DestroyExceptionInfo(exception);
	unlink(font_path);

	return 0;
}