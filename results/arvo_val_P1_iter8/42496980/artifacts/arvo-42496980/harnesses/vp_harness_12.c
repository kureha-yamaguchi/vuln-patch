#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H5 harness: text_decoder_decode_wstring / string_decoder_getc_wchar
 *
 * Root cause under analysis: the per-encoding getc routines in encoding.c
 * dereference *decoder->current before checking it against decoder->end, and
 * ReadClause's SSML lookahead paths call GetC() after the input is exhausted
 * (truncated "<tag", "&entity", etc.).  The reported crash was on the UTF-8
 * decoder.  This harness drives the SAME buffer through the espeakCHARS_WCHAR
 * input mode, so the post-EOF GetC lands in the wchar_t decoder path
 * (text_decoder_decode_wstring -> string_decoder_getc_wchar), which reads
 * sizeof(wchar_t) bytes per char under the identical no-bounds-check contract
 * and over-reads by up to 4 bytes.
 *
 * Route opened that the accepted harnesses do not take:
 *   - espeak_Synth with espeakCHARS_WCHAR (wchar_t input) and espeakSSML set,
 *     passing the fuzz bytes reinterpreted as wchar_t[] + 0 terminator.
 * This enters text_decoder_decode_wstring, a decode path no accepted harness
 * exercises, while still reaching ReadClause/GetC through the same clause scan.
 *
 * We keep the reference harness's UTF-8 anchor as the FIRST call so the
 * recorded 2-byte PoC still reproduces the known crash on the vulnerable
 * build, then perform the WCHAR divergence as a second call on the same data
 * (which is the real work that runs on the fixed build).
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* --- Anchor: the reference harness's UTF-8 mapping, verbatim-ish ---
	 * Keeps the recorded PoC ("<w") valid as a seed and reproduces the known
	 * crash site on the vulnerable build.  Note we pass the bytes as a
	 * NUL-terminated string just like the reference target.
	 */
	{
		char *str = malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
			free(str);
		}
	}

	/* --- Divergence (H5): same bytes, WCHAR decoder path ---
	 * Reinterpret the fuzz bytes as a wchar_t array and append a wchar_t 0
	 * terminator.  text_decoder_decode_wstring derives decoder->end from the
	 * wcslen of this buffer; a truncated SSML construct at the end then drives
	 * ReadClause's post-EOF GetC into string_decoder_getc_wchar, over-reading
	 * by sizeof(wchar_t).  We let the fuzzer own the entire wchar content; the
	 * seed "<w" survives because the first two bytes become the first wchar.
	 *
	 * The leading bytes also control exactly where the truncation lands, so we
	 * deliberately do NOT clamp or sanitise them.
	 */
	{
		size_t n = size / sizeof(wchar_t); /* whole wchars carried by payload */
		/* Always allocate room for at least the terminator. */
		wchar_t *wbuf = malloc((n + 1) * sizeof(wchar_t));
		if (wbuf) {
			if (n > 0)
				memcpy(wbuf, data, n * sizeof(wchar_t));
			wbuf[n] = 0; /* wchar_t NUL terminator */

			/* espeakCHARS_WCHAR selects the wchar_t decoder; espeakSSML
			 * enables the '<' tag and '&' entity lookahead branches that
			 * perform the unchecked post-EOF GetC. */
			int wflags = espeakCHARS_WCHAR | espeakSSML;
			espeak_Synth((const char *)wbuf,
			             (n + 1) * sizeof(wchar_t),
			             0, POS_CHARACTER, 0,
			             wflags, NULL, NULL);
			free(wbuf);
		}
	}

	return 0;
}