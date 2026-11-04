#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Same bytes-to-API mapping as the reference harness: copy into a
	 * NUL-terminated buffer, no re-encoding, no length prefix. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* NEW ROUTE: drive the same input into TranslateClause / ReadClause /
	 * GetC / text_decoder_getc / string_decoder_getc_utf_8 via the
	 * espeak_TextToPhonemes entry point, which no accepted harness calls.
	 * This path reaches TranslateClause directly (not through
	 * SpeakNextClause/Synthesize), exercising the vulnerable UTF-8 decoder
	 * frame along a path the fix may not have hardened.
	 *
	 * espeak_TextToPhonemes consumes text incrementally, advancing the
	 * textptr; loop until it is exhausted so the whole payload (including
	 * truncated multibyte sequences near end-of-buffer) is decoded. */
	const void *textptr = (const void *)str;
	int guard = 0;
	while (textptr != NULL && *((const char *)textptr) != 0 && guard < 4096) {
		const void *before = textptr;
		espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8, 0 /* phonememode */);
		guard++;
		if (textptr == before)
			break; /* no progress: avoid spinning */
	}

	/* Also exercise the originally-reported route (espeak_Synth ->
	 * Synthesize -> SpeakNextClause -> TranslateClause) so that on a fixed
	 * build both decode paths are explored from the same fuzzed input. */
	espeak_Synth((const char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}