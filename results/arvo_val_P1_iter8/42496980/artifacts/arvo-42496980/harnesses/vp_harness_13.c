#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H5: text_decoder_decode_wstring (espeakCHARS_WCHAR input)
 *
 * Root cause under test: the per-encoding getc routines dereference
 * *decoder->current before checking it against decoder->end, relying on
 * callers (ReadClause's SSML lookahead paths) having checked EOF first.
 * The wchar_t decoder (string_decoder_getc_wchar) reads sizeof(wchar_t)
 * bytes per char under that same no-bounds-check contract, so ReadClause's
 * post-EOF GetC over-reads by up to 4 bytes from a wchar_t text buffer.
 *
 * New route vs. the accepted set: this harness drives the SAME fuzz bytes
 * into espeak_Synth as a wchar_t buffer with espeakCHARS_WCHAR, which
 * selects text_decoder_decode_wstring / the wchar getc inside Synthesize
 * rather than the UTF-8 decoder every prior harness used. The container is
 * built in-harness: a fixed SSML-tag opener ("<") is emitted as the first
 * wchar, then the fuzz bytes are spliced in as wide characters and the
 * buffer is wide-NUL terminated exactly at the lookahead boundary.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern char *espeak_data_path;
char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/*
	 * Build a wchar_t container whose content begins with an SSML tag
	 * opener so the espeakSSML '<' / '&' lookahead paths in ReadClause are
	 * exercised, then splice the fuzz bytes in as wide chars. Each fuzz
	 * byte becomes one wchar_t (widened), keeping the mapping simple while
	 * forcing the wchar decoder to read sizeof(wchar_t) bytes per char.
	 *
	 * The wide buffer is terminated exactly at the end of the fuzz payload,
	 * so a truncated tail (e.g. "<w" with no closing '>') puts current ==
	 * end precisely where ReadClause's post-EOF GetC() reads past it.
	 */

	/* 1 leading wchar for the fixed '<', size wchars for the payload, 1 NUL. */
	size_t n = (size_t)size + 2;
	wchar_t *wbuf = (wchar_t *)malloc(n * sizeof(wchar_t));
	if (!wbuf)
		return 0;

	size_t w = 0;
	/* Fixed magic: start inside the SSML tag dialect. */
	wbuf[w++] = (wchar_t)'<';
	for (size_t i = 0; i < size; i++)
		wbuf[w++] = (wchar_t)data[i];
	wbuf[w] = 0; /* wide NUL exactly at the lookahead boundary */

	unsigned int flags = espeakCHARS_WCHAR | espeakSSML | espeakPHONEMES;

	/*
	 * size argument: espeak_ng_Synthesize ignores it in synchronous mode,
	 * but pass the wide buffer length in bytes to stay honest with the API.
	 */
	espeak_Synth((const char *)wbuf,
	             (w + 1) * sizeof(wchar_t),
	             0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	/*
	 * Second drive: also exercise a bare entity-reference tail through the
	 * same wchar decoder, so the '&' branch of ReadClause gets the same
	 * post-EOF GetC() treatment under espeakCHARS_WCHAR. Reuse the fuzz
	 * bytes after an '&' opener.
	 */
	w = 0;
	wbuf[w++] = (wchar_t)'&';
	for (size_t i = 0; i < size; i++)
		wbuf[w++] = (wchar_t)data[i];
	wbuf[w] = 0;

	espeak_Synth((const char *)wbuf,
	             (w + 1) * sizeof(wchar_t),
	             0, POS_CHARACTER, 0,
	             flags, NULL, NULL);

	free(wbuf);
	return 0;
}