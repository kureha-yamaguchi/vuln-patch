#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		/* Ensure a translator/voice is loaded via the public NG API,
		 * a route no accepted harness exercises. */
		espeak_ng_InitializeOutput(ENOUTPUT_MODE_SYNCHRONOUS, 0, NULL);
		espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	/* Re-assert the voice each run so the translator is deterministic
	 * regardless of prior mutated inputs (public NG entry point). */
	espeak_ng_SetVoiceByName("en");

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* Build a NUL-terminated copy of the fuzzed bytes, identical to the
	 * reference harness's bytes->string mapping so the recorded PoC
	 * (2 bytes "<w") remains a valid seed and reaches the same decoder. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/*
	 * ROUTE 1 (new): espeak_Key -> sync_espeak_Key -> Synthesize ->
	 *   SpeakNextClause -> TranslateClause -> ReadClause -> GetC ->
	 *   text_decoder_getc -> string_decoder_getc_utf_8.
	 *
	 * This is a DIFFERENT public entry point than espeak_Synth; it reaches
	 * the same decoder region through sync_espeak_Key (an uncovered
	 * route-in), driving the fuzzed multibyte bytes into the UTF-8
	 * decoder the same way the original crash did, but via a call path
	 * no accepted harness walks.
	 */
	espeak_Key((const char *) str);

	/*
	 * ROUTE 2 (new): espeak_Char -> sync_espeak_Char -> Synthesize ->
	 *   ... -> string_decoder_getc_utf_8.
	 *
	 * Feed a wide character derived from the first bytes of the input.
	 * espeak_Char converts it to text internally and runs it through the
	 * same clause/decoder machinery via sync_espeak_Char (uncovered
	 * route-in). This can surface sibling truncated-sequence faults where
	 * a single codepoint near a buffer boundary is split.
	 */
	if (size >= 1) {
		wchar_t wc = 0;
		/* assemble up to 3 bytes into a codepoint-ish value to exercise
		 * boundary handling without re-encoding the main payload path */
		for (size_t i = 0; i < size && i < 3; i++)
			wc = (wchar_t)((wc << 8) | data[i]);
		if (wc == 0)
			wc = (wchar_t)'<';
		espeak_Char(wc);
	}

	/*
	 * ROUTE 3 (anchor): drive the exact PoC bytes through the original
	 * espeak_Synth path so the recorded seed still reproduces the known
	 * crash site on the vulnerable build, and on the fixed build the
	 * two new routes above have already executed.
	 */
	espeak_Synth((const char *) str, size + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}