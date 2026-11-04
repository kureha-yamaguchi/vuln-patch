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
		initialized = 1;
	}

	/* Select the voice explicitly through the public ng API: this drives
	   espeak_ng_SetVoiceByName, a route not taken by the plain synth harness,
	   and sets translator->encoding which feeds the UTF-8 decoder boundary logic. */
	espeak_ng_SetVoiceByName("en");

	/* Carve a one-byte selector to pick the entry path / encoding, but keep
	   the PoC's bytes-to-API mapping: the remainder is the NUL-terminated text,
	   exactly as the reference harness passes (data, size). */
	uint8_t mode = 0;
	const uint8_t *payload = data;
	size_t plen = size;
	if (size >= 1) {
		mode = data[0];
		/* keep the anchor intact for the seed: when the whole input is used as
		   text (no carving) the recorded PoC still reaches the decoder. We only
		   carve for mutated inputs by routing the full buffer as text below. */
	}

	/* Always run the primary anchored route with the full, unmodified bytes so
	   the recorded 2-byte PoC still reaches string_decoder_getc_utf_8. */
	{
		char *str = malloc(plen + 1);
		if (str) {
			memcpy(str, payload, plen);
			str[plen] = 0;

			int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

			/* NEW ROUTE: espeak_Synth_Mark reaches sync_espeak_Synth_Mark ->
			   Synthesize -> SpeakNextClause -> ... -> text_decoder_getc ->
			   string_decoder_getc_utf_8, a sibling entry point into the same
			   decoder frame not covered by the plain espeak_Synth harness. */
			espeak_Synth_Mark((const char *) str, plen + 1, "mark0", 0,
			                   flags, NULL, NULL);

			free(str);
		}
	}

	/* Second route: feed the same bytes with a non-UTF8 encoding selector so the
	   decoder's lead-byte / multi-byte EOF boundary logic is exercised on a
	   different byte-to-codepoint mapping, again via the Mark entry point. */
	{
		char *str = malloc(plen + 1);
		if (str) {
			memcpy(str, payload, plen);
			str[plen] = 0;

			int flags;
			switch (mode & 0x03) {
			case 0:  flags = espeakCHARS_UTF8 | espeakSSML; break;
			case 1:  flags = espeakCHARS_8BIT | espeakSSML; break;
			case 2:  flags = espeakCHARS_AUTO | espeakSSML; break;
			default: flags = espeakCHARS_UTF8 | espeakPHONEMES; break;
			}

			espeak_Synth_Mark((const char *) str, plen + 1, "mark1", 0,
			                   flags, NULL, NULL);

			free(str);
		}
	}

	return 0;
}