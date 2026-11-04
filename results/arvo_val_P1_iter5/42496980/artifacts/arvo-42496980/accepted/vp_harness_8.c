#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <stdio.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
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
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * H2 route: drive GetC via the punctuation-announcement path.
	 *
	 * We build the text buffer so the clause reader hits a punctuation
	 * character (which can push ReadClause/AnnouncePunctuation into asking
	 * for additional characters near the end of the buffer), immediately
	 * followed by the fuzzer-owned payload whose trailing byte(s) the
	 * mutator can drive to a UTF-8 lead byte (0xC0/0xD0/0xE0/0xF0) at the
	 * very end of the decoder buffer. That is the controlling field for the
	 * off-by-one read in string_decoder_getc_utf_8 reached through GetC.
	 *
	 * The first carved byte selects which punctuation char we prepend so
	 * libFuzzer explores several announcement triggers; the whole remaining
	 * range is handed to the library unclamped.
	 */
	static const char puncts[] = { '.', ',', '?', '!', ':', ';', '(', ')' };
	char lead = puncts[data[0] & 0x07];

	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* buffer layout: [punct][space][payload] + NUL */
	size_t total = 2 + payload_len;
	char *str = (char *) malloc(total + 1);
	if (!str)
		return 0;
	str[0] = lead;
	str[1] = ' ';
	if (payload_len)
		memcpy(str + 2, payload, payload_len);
	str[total] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/*
	 * New route: use the espeak_ng_* layer (explicit size), which routes
	 * through espeak_ng_Synthesize -> sync_espeak_Synth -> Synthesize ->
	 * text_decoder_decode_string_multibyte (sets decoder->end from this
	 * buffer) -> SpeakNextClause -> TranslateClause -> ReadClause -> GetC.
	 * Passing size exactly like the reference harness (len + 1, counting the
	 * terminator) keeps the recorded PoC a valid seed.
	 */
	espeak_ng_Synthesize(str, total + 1, 0, POS_CHARACTER, 0,
	                     synth_flags, NULL, NULL);

	/*
	 * Metamorphic / idempotence oracle:
	 * Synthesizing the identical buffer a second time must also complete
	 * (the decoder is recreated per call from the same bytes). If the first
	 * call left the decoder in a corrupted-but-non-crashing state such that
	 * an equivalent second call behaves differently (e.g. status flips from
	 * OK to a failure for identical input), that is a state-leak the
	 * sanitizer would not flag. We only assert the status is reproducible
	 * for byte-identical input, which must hold for any correct impl.
	 */
	espeak_ng_STATUS s1, s2;
	{
		char *b1 = (char *) malloc(total + 1);
		char *b2 = (char *) malloc(total + 1);
		if (b1 && b2) {
			memcpy(b1, str, total + 1);
			memcpy(b2, str, total + 1);
			s1 = espeak_ng_Synthesize(b1, total + 1, 0, POS_CHARACTER, 0,
			                          synth_flags, NULL, NULL);
			s2 = espeak_ng_Synthesize(b2, total + 1, 0, POS_CHARACTER, 0,
			                          synth_flags, NULL, NULL);
			if (s1 != s2) {
				fprintf(stderr,
				    "[oracle:ng_synth_idempotent] identical input gave "
				    "status %d then %d\n", (int)s1, (int)s2);
				abort();
			}
		}
		free(b1);
		free(b2);
	}

	free(str);
	return 0;
}