#include <vips/vips.h>

/*
 * Harness goal: drive the fuzzed input through libvips' JXL loader so that
 * decoding reaches the libjxl render pipeline blending stage
 * (jxl::N_AVX2::BlendingStage::ProcessRow) via the public vips API.
 *
 * The reference smartcrop_fuzzer maps (data, size) straight into
 * vips_image_new_from_buffer(), which is exactly the byte-to-API mapping the
 * recorded PoC was shaped for: the JXL codestream bytes flow into the libvips
 * foreign JXL loader, which calls JxlDecoderProcessInput ->
 * JxlDecoderProcessCodestream -> FrameDecoder::FinalizeFrame -> Flush ->
 * ModularFrameDecoder::FinalizeDecoding -> LowMemoryRenderPipeline ->
 * BlendingStage::ProcessRow.
 *
 * We keep that exact mapping (no re-encoding, no length prefix), but instead of
 * driving vips_smartcrop() we force the pixels to actually be materialised
 * (which is what triggers the render pipeline to run to completion) by writing
 * the decoded image to a memory buffer. That exercises the blending region
 * along a different, more direct route than smartcrop's cropping/analysis path.
 */

extern "C" int
LLVMFuzzerInitialize( int *argc, char ***argv )
{
	vips_concurrency_set( 1 );
	return( 0 );
}

extern "C" int
LLVMFuzzerTestOneInput( const guint8 *data, size_t size )
{
	VipsImage *image;

	if( size < 1 || size > 100 * 1024 * 1024 )
		return( 0 );

	/* Same bytes-to-API mapping as the reference harness: hand the raw
	 * fuzz bytes straight to the loader. "" lets vips sniff the format,
	 * which for the PoC resolves to the JXL loader. */
	if( !(image = vips_image_new_from_buffer( data, size, "", NULL )) )
		return( 0 );

	/* Bound the work so we don't time out, but keep thresholds generous
	 * enough that typical decoded frames still flow through. */
	if( image->Xsize > 1024 ||
		image->Ysize > 1024 ||
		image->Bands > 16 ) {
		g_object_unref( image );
		return( 0 );
	}

	/* Force the full decode / render pipeline to run by materialising every
	 * pixel into memory. vips is lazy: new_from_buffer only parses headers,
	 * so we must actually consume the pixels to reach the blending stage.
	 *
	 * We use vips_image_write_to_memory, which pulls the whole image through
	 * the pipeline region-by-region (vips_region_prepare ->
	 * vips_foreign_load_jxl_process -> JxlDecoderProcessInput -> ... ->
	 * BlendingStage::ProcessRow). */
	{
		size_t result_len = 0;
		void *buf = vips_image_write_to_memory( image, &result_len );
		if( buf )
			g_free( buf );
	}

	g_object_unref( image );

	return( 0 );
}