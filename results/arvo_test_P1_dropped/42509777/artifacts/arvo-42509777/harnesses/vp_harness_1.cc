#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <vips/vips.h>

/*
 * Root cause under analysis:
 *   jxl::N_AVX2::BlendingStage::ProcessRow reads blending_info_ /
 *   extra_channel_blending_info[] sized from the frame header, while the
 *   blend row pointers are derived from image/extra-channel dimensions that
 *   can disagree with the header (custom frame origin / blending enabled on a
 *   frame whose referenced background or extra-channel planes have different
 *   extents). ProcessRow is reached via the JXL decoder's render pipeline when
 *   a frame with blending is finalized.
 *
 * In libvips this is reached by decoding a JXL image buffer:
 *   vips_image_new_from_buffer -> vips_foreign_load_jxl_* ->
 *   JxlDecoderProcessInput -> ...Codestream -> FrameDecoder::FinalizeFrame ->
 *   Flush -> ModularFrameDecoder::FinalizeDecoding -> render pipeline ->
 *   LowMemoryRenderPipeline::ProcessBuffers -> RenderRect ->
 *   BlendingStage::ProcessRow.
 *
 * The reference harness stops at vips_smartcrop (which only runs smartcrop on a
 * fully-materialised image). To force the JXL decoder to actually render every
 * pixel (and therefore run the blending stage over the whole frame, including
 * the edge rows where the overflow lives) we must pull pixels out of the image.
 * This harness anchors on the same bytes-to-API mapping as the reference
 * (data,size passed straight to vips_image_new_from_buffer) and then diverges by
 * forcing full pixel materialisation through several direct routes instead of
 * smartcrop, opening the render-pipeline path for mutation.
 */

extern "C" int
LLVMFuzzerInitialize(int *argc, char ***argv)
{
	vips_concurrency_set(1);
	return 0;
}

static void
force_materialise(VipsImage *image)
{
	/* Route 1: write the whole thing to a memory buffer. This drives the
	 * region generators across every tile of the image, exercising the JXL
	 * decoder's render pipeline over the full frame including the boundary
	 * rows that BlendingStage::ProcessRow trips over. */
	VipsImage *mem = vips_image_new_memory();
	if (mem) {
		if (vips_image_write(image, mem)) {
			/* ignore error, mem still needs unref */
		}
		g_object_unref(mem);
	}
}

extern "C" int
LLVMFuzzerTestOneInput(const guint8 *data, size_t size)
{
	VipsImage *image;
	double d;

	if (size > 100 * 1024 * 1024)
		return 0;

	/* Same bytes-to-API mapping as the reference harness: feed the raw
	 * buffer straight in, no re-encoding, no length prefix. This keeps the
	 * recorded PoC valid as a seed. */
	if (!(image = vips_image_new_from_buffer(data, size, "", NULL)))
		return 0;

	/* Keep the same sanity bounds as the reference so we don't blow up on
	 * giant images unrelated to the bug. */
	if (image->Xsize > 4096 ||
	    image->Ysize > 4096 ||
	    image->Bands > 8) {
		g_object_unref(image);
		return 0;
	}

	/* Diverge from the reference: instead of smartcrop, force the decoder
	 * to render the full frame via several direct consumer routes. Each
	 * drives vips_region_prepare over the image, which pumps the JXL
	 * render pipeline (and thus the blending stage) over the whole frame. */
	force_materialise(image);

	/* Route 2: a simple reduction forces a second, independent full scan of
	 * the pixels (different region tiling / generator ordering), giving the
	 * fuzzer another way to hit the boundary-row blend overflow. */
	{
		VipsImage *out = NULL;
		if (!vips_avg(image, &d, NULL)) {
			/* vips_avg returns a scalar, nothing to unref */
		}
		(void) out;
	}

	/* Route 3: a geometric copy + statistics pass, another generator chain
	 * over the same decoded frame. */
	{
		VipsImage *copy = NULL;
		if (!vips_copy(image, &copy, NULL)) {
			if (!vips_max(copy, &d, NULL)) {
				/* scalar result */
			}
			g_object_unref(copy);
		}
	}

	g_object_unref(image);

	return 0;
}