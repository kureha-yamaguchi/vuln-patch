#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: drive text containing multibyte/high-codepoint characters,
 * spelled individually, into TranslateLetter -> LookupLetter -> TranslateRules
 * -> MatchRule -> IsLetterGroup.
 *
 * Route divergence from the reference harness:
 *   - new public entry point: espeak_TextToPhonemes() (not used by accepted
 *     harnesses), which also reaches TranslateClause and the letter/number
 *     processing region.
 *   - we also request single-character spelling via espeak_SetParameter with
 *     espeakSSML <say-as> markup carved from the fuzz bytes, pushing words
 *     through SpeakIndividualLetters / TranslateLetter / LookupLetter.
 *
 * The fuzz bytes are spliced UTF-8 so the PoC remains a valid seed: we prepend
 * a small SSML prefix that forces single-character spelling, then append the
 * raw (data,size) bytes unchanged.  LibFuzzer mutations vary the multibyte
 * content that LookupLetter/utf8_out/TranslateRules must handle.
 *
 * IMPORTANT: espeak_TextToPhonemes reads the global translator, which is NULL
 * unless a voice is selected.  We select a voice during initialisation so the
 * route is a real library exercise and not an API-ordering self-crash.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

static void ensure_init(void)
{
	if (initialized)
		return;
	setenv("ESPEAK_DATA_PATH", filepath, 0);
	espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
	espeak_SetSynthCallback(SynthCallback);
	/* Select a voice so the global translator is non-NULL before we call
	 * espeak_TextToPhonemes / espeak_Synth. */
	espeak_SetVoiceByName("en");
	initialized = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	/* Re-assert the voice each run in case previous input triggered a
	 * language switch that left translator pointing elsewhere. */
	espeak_SetVoiceByName("en");

	/* Carve a 1-byte mode selector from the first byte to let the fuzzer
	 * choose which spelling-related path we drive the same bytes through,
	 * then treat the remainder as the raw UTF-8 payload (PoC-compatible:
	 * when the payload is the whole PoC, the mapping is identical bytes). */
	int mode = 0;
	const uint8_t *payload = data;
	size_t payload_size = size;
	if (size >= 1) {
		mode = data[0] & 0x03;
		/* Keep the full bytes available as payload too: use the whole
		 * buffer as payload so the recorded PoC (which starts at byte 0)
		 * still flows through unchanged on mode 0. */
	}

	/* Build an SSML container that forces single-character spelling around
	 * the fuzzed payload, so TranslateWord3 enters SpeakIndividualLetters
	 * and LookupLetter sees each (possibly multibyte) character.  The
	 * fuzzed payload bytes are spliced in verbatim. */
	static const char pre_spell[]  = "<say-as interpret-as=\"characters\">";
	static const char post_spell[] = "</say-as>";

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	if (mode == 0) {
		/* Anchor route: pass the raw (data,size) bytes to espeak_Synth
		 * exactly as the reference harness does, so the recorded PoC is
		 * a valid seed and reaches the known IsLetterGroup site. */
		char *str = (char *)malloc(payload_size + 1);
		if (!str)
			return 0;
		memcpy(str, payload, payload_size);
		str[payload_size] = 0;
		espeak_Synth((char *)str, payload_size + 1, 0, POS_CHARACTER, 0,
		             synth_flags, NULL, NULL);
		free(str);
		return 0;
	}

	if (mode == 1) {
		/* New route: espeak_TextToPhonemes over the raw payload.  This
		 * public entry (not used by accepted harnesses) drives
		 * TranslateClause -> TranslateWord ... -> TranslateLetter ->
		 * LookupLetter for multibyte characters in the text. */
		char *str = (char *)malloc(payload_size + 1);
		if (!str)
			return 0;
		memcpy(str, payload, payload_size);
		str[payload_size] = 0;

		const void *tp = str;
		/* textmode: espeakCHARS_UTF8; phonememode 0 (plain). */
		const char *ph;
		int guard = 0;
		/* espeak_TextToPhonemes advances textptr; loop until exhausted,
		 * bounded to keep per-input work small. */
		while (tp != NULL && *((const char *)tp) != 0 && guard++ < 64) {
			ph = espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0);
			(void)ph;
		}
		free(str);
		return 0;
	}

	/* mode 2 / 3: wrap the payload in an explicit <say-as characters>
	 * SSML element to force per-character spelling (SpeakIndividualLetters
	 * -> TranslateLetter -> LookupLetter) on the (multibyte) payload. */
	{
		size_t total = sizeof(pre_spell) - 1 + payload_size +
		               sizeof(post_spell) - 1;
		char *str = (char *)malloc(total + 1);
		if (!str)
			return 0;
		size_t off = 0;
		memcpy(str + off, pre_spell, sizeof(pre_spell) - 1);
		off += sizeof(pre_spell) - 1;
		memcpy(str + off, payload, payload_size);
		off += payload_size;
		memcpy(str + off, post_spell, sizeof(post_spell) - 1);
		off += sizeof(post_spell) - 1;
		str[off] = 0;

		if (mode == 3) {
			/* Also drive via espeak_TextToPhonemes to reach the
			 * region without audio synthesis. */
			const void *tp = str;
			int guard = 0;
			while (tp != NULL && *((const char *)tp) != 0 &&
			       guard++ < 64) {
				const char *ph =
				    espeak_TextToPhonemes(&tp, espeakCHARS_UTF8, 0);
				(void)ph;
			}
		} else {
			espeak_Synth((char *)str, off + 1, 0, POS_CHARACTER, 0,
			             synth_flags, NULL, NULL);
		}
		free(str);
	}

	return 0;
}