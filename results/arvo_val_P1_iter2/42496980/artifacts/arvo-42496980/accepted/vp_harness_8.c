#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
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

	/* Keep the reference harness's bytes-to-API mapping: the fuzzed bytes
	   become a NUL-terminated multibyte (UTF-8) text buffer, no re-encoding,
	   no length prefix. The recorded PoC "<w" stays a valid seed. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/*
	 * NEW ROUTE:
	 *
	 * espeak_TextToPhonemes() is a public entry point that calls
	 * TranslateClause() directly (speech.c:858) -- it does NOT go through
	 * SpeakNextClause()/Synthesize() the way espeak_Synth() does. From
	 * TranslateClause the path continues:
	 *   TranslateClause -> ReadClause -> GetC -> text_decoder_getc
	 *                   -> string_decoder_getc_utf_8   (the crash frame)
	 *
	 * So the same UTF-8 decoder root cause (reading past decoder->end on a
	 * truncated multibyte lead byte) is reachable here along a path the fix
	 * did not necessarily harden, and from a different clause-driving loop.
	 *
	 * espeak_TextToPhonemes consumes the text via a pointer-to-pointer that
	 * it advances; it is also re-entrant (keeps returning phoneme strings
	 * until the text is exhausted), so we drain it to drive every clause of
	 * the input through the decoder.
	 */
	const char *textptr = str;
	int textmode = espeakCHARS_UTF8;            /* same encoding as the PoC seed */
	int phonememode = 0x01;                      /* IPA / separated phonemes output */

	int guard = 0;
	while (textptr != NULL && *textptr != 0 && guard < 4096) {
		const void *vp = (const void *)textptr;
		const char *phon = espeak_TextToPhonemes(&vp, textmode, phonememode);
		(void)phon;
		/* vp has been advanced past the consumed clause */
		if ((const char *)vp == textptr) {
			/* no progress -- avoid spinning */
			break;
		}
		textptr = (const char *)vp;
		guard++;
	}

	/*
	 * Also exercise the sibling output-mode flag combinations so mutations of
	 * the PoC explore the same decoder region with the alternate phoneme
	 * formatting paths through GetTranslatedPhonemeString()/TranslateClause.
	 */
	{
		const char *tp2 = str;
		const void *vp2 = (const void *)tp2;
		const char *p2 = espeak_TextToPhonemes(&vp2, espeakCHARS_AUTO, 0);
		(void)p2;
	}

	free(str);
	return 0;
}