#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

#include <stddef.h>
#include <stdio.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int* argc, char*** argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Same bytes-to-string mapping as the reference harness; extra zero
	 * padding only guards multi-byte lookahead in utf8_in on the key route. */
	char *str = malloc(size + 8);
	if (!str)
		return 0;
	memcpy(str, data, size);
	memset(str + size, 0, 8);

	/* NEW ROUTE 1: espeak_Key -> sync_espeak_Key -> (single char ?
	 * sync_espeak_Char : Synthesize(flags=0, auto charset, no SSML))
	 * -> SpeakNextClause -> TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc. The same fuzzed bytes reach the decoder through a
	 * different entry point and a different decoder mode (CHARS_AUTO). */
	if (size > 0 && str[0] != 0) {
		espeak_Key(str);
	}

	/* NEW ROUTE 2: espeak_Char -> sync_espeak_Char, which wraps a single
	 * character into an SSML <say-as> string and feeds it to Synthesize. */
	if (size > 0) {
		wchar_t ch = (wchar_t)data[0];
		if (size > 1)
			ch = (wchar_t)((data[0] << 8) | data[1]);
		if (ch != 0)
			espeak_Char(ch);
	}

	/* Anchored call: identical to the reference harness mapping so the
	 * recorded PoC remains a valid seed. */
	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
	espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}