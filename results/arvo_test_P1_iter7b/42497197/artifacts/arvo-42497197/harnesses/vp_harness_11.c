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
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H3: LookupLetter via the individual-letter spelling path.
 *
 * Route: espeak_Synth( SSML <say-as interpret-as="characters"> ... )
 *   -> TranslateClause -> TranslateWord -> TranslateWord3
 *   -> SpeakIndividualLetters -> TranslateLetter -> LookupLetter
 *   -> TranslateRules -> MatchRule -> IsLetterGroup
 *
 * The fuzz bytes are spliced into the character payload so that multibyte /
 * high-codepoint "letters" are spelled one at a time, exercising the
 * fixed-size single_letter[10] buffer in LookupLetter and the word-boundary
 * reads in IsLetterGroup/MatchRule.
 *
 * To avoid tripping the *unrelated* UTF-8 input-decoder over-read bug
 * (string_decoder_getc_utf_8), the payload is sanitized so that it contains
 * only complete UTF-8 sequences and never leaves a multibyte lead byte
 * dangling at the tail; the buffer is NUL-terminated and the true allocated
 * length is passed to espeak_Synth.
 */

/* number of continuation bytes expected after a UTF-8 lead byte, or -1/0 */
static int utf8_seq_len(unsigned char b) {
	if (b < 0x80) return 1;            /* ASCII */
	if (b < 0xC0) return 0;            /* stray continuation byte */
	if (b < 0xE0) return 2;
	if (b < 0xF0) return 3;
	if (b < 0xF4) return 4;
	return 0;                          /* invalid lead */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, filepath, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* ensure a voice/dictionary is loaded so TranslateRules has data */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Cap work per input to keep the fuzzer fast. */
	size_t payload_n = size;
	if (payload_n > 512)
		payload_n = 512;

	/*
	 * Build a sanitized UTF-8 payload from the fuzz bytes.
	 *
	 * We copy complete UTF-8 sequences only. If a lead byte announces more
	 * continuation bytes than remain in the (capped) input, we stop before it
	 * so that no partial multibyte sequence is ever handed to the decoder.
	 * Stray continuation bytes (0x80-0xBF with no lead) are dropped.
	 * A byte that would otherwise be a NUL is converted to a space so it does
	 * not prematurely terminate the text inside the clause.
	 */
	size_t clean_cap = payload_n + 1;
	unsigned char *clean = (unsigned char *)malloc(clean_cap);
	if (!clean)
		return 0;

	size_t ci = 0;
	for (size_t i = 0; i < payload_n;) {
		unsigned char b = data[i];
		int need = utf8_seq_len(b);
		if (need == 0) {
			/* stray continuation / invalid lead: skip it */
			i++;
			continue;
		}
		if (i + (size_t)need > payload_n) {
			/* incomplete trailing sequence: stop, do not emit a partial */
			break;
		}
		/* verify the continuation bytes are well-formed */
		int ok = 1;
		for (int k = 1; k < need; k++) {
			unsigned char cb = data[i + k];
			if (cb < 0x80 || cb >= 0xC0) { ok = 0; break; }
		}
		if (!ok) {
			i++;
			continue;
		}
		/* emit the complete sequence (NUL -> space) */
		for (int k = 0; k < need; k++) {
			unsigned char ob = data[i + k];
			if (need == 1 && ob == 0)
				ob = ' ';
			clean[ci++] = ob;
		}
		i += need;
	}
	clean[ci] = 0;

	if (ci == 0) {
		free(clean);
		return 0;
	}

	/*
	 * Wrap the sanitized payload in SSML that forces per-character spelling.
	 * This drives SpeakIndividualLetters -> TranslateLetter -> LookupLetter
	 * for each (possibly multibyte) character of the payload.
	 */
	static const char pre[]  = "<say-as interpret-as=\"characters\">";
	static const char post[] = "</say-as>";

	size_t total = (sizeof(pre) - 1) + ci + (sizeof(post) - 1);
	char *text = (char *)malloc(total + 1);
	if (!text) {
		free(clean);
		return 0;
	}

	size_t off = 0;
	memcpy(text + off, pre, sizeof(pre) - 1);  off += sizeof(pre) - 1;
	memcpy(text + off, clean, ci);             off += ci;
	memcpy(text + off, post, sizeof(post) - 1); off += sizeof(post) - 1;
	text[off] = 0;

	free(clean);

	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	/* Pass the true allocated length (content + NUL) so the decoder never
	 * reads past the buffer. */
	espeak_Synth(text, off + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/*
	 * Second route into the same region: drive the same sanitized payload
	 * again WITHOUT the say-as wrapper but through SAYAS single-char spelling
	 * via espeak_SetParameter, so individual-letter translation is exercised
	 * from a different option path. This re-enters SpeakIndividualLetters /
	 * TranslateLetter / LookupLetter through a mode the first call did not use.
	 */
	{
		size_t total2 = ci;
		char *text2 = (char *)malloc(total2 + 1);
		if (text2) {
			memcpy(text2, text + (sizeof(pre) - 1), ci);
			text2[ci] = 0;
			/* speak punctuation/characters mode toggled to spell out */
			espeak_SetParameter(espeakCAPITALS, 2, 0);
			espeak_Synth(text2, ci + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8, NULL, NULL);
			espeak_SetParameter(espeakCAPITALS, 0, 0);
			free(text2);
		}
	}

	free(text);
	return 0;
}