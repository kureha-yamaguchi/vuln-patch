#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
static char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav; (void) numsamples; (void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Append codepoint as UTF-8 into buf at *pos, bounded by cap. */
static void append_utf8(char *buf, size_t *pos, size_t cap, unsigned int c) {
	if (*pos + 4 >= cap) return;
	if (c < 0x80) {
		buf[(*pos)++] = (char)c;
	} else if (c < 0x800) {
		buf[(*pos)++] = (char)(0xC0 | (c >> 6));
		buf[(*pos)++] = (char)(0x80 | (c & 0x3F));
	} else if (c < 0x10000) {
		buf[(*pos)++] = (char)(0xE0 | (c >> 12));
		buf[(*pos)++] = (char)(0x80 | ((c >> 6) & 0x3F));
		buf[(*pos)++] = (char)(0x80 | (c & 0x3F));
	} else {
		c &= 0x1FFFFF;
		buf[(*pos)++] = (char)(0xF0 | (c >> 18));
		buf[(*pos)++] = (char)(0x80 | ((c >> 12) & 0x3F));
		buf[(*pos)++] = (char)(0x80 | ((c >> 6) & 0x3F));
		buf[(*pos)++] = (char)(0x80 | (c & 0x3F));
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Ensure a translator exists so we never hit a NULL translator. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Route H3: force the "spell individual letters" path so that each
	 * character is pushed through TranslateLetter -> LookupLetter ->
	 * TranslateRules -> MatchRule -> IsLetterGroup. We select character
	 * say-as mode so TranslateWord3 invokes SpeakIndividualLetters. */
	espeak_SetParameter(espeakCAPITALS, 2, 0); /* say "capital" / exercise letter naming */

	/*
	 * Build the clause text OURSELVES into a well-formed, decoder-safe
	 * UTF-8 buffer. We carve codepoints from the fuzz bytes and emit
	 * them as complete multibyte sequences separated by spaces, so that
	 * the UTF-8 text decoder (string_decoder_getc_utf_8 / ReadClause)
	 * never walks off the end: every sequence we emit is fully formed
	 * and the buffer is NUL terminated with trailing spaces.
	 *
	 * Letters are spelled individually via the SSML say-as="characters"
	 * wrapper, so the real stress is on the letter-group / dictionary
	 * rule matching, which is the region under test. The high codepoints
	 * we construct (multibyte letters) are exactly the H3 variant: a
	 * multibyte letter forces single_letter[len+2]/[3+len] writes in
	 * LookupLetter and feeds an under-bounded word into TranslateRules.
	 */
	size_t cap = size * 5 + 64;
	char *text = (char *)malloc(cap);
	if (!text)
		return 0;

	size_t pos = 0;
	/* SSML wrapper to force characters mode (spell each letter). */
	const char *pre = "<say-as interpret-as=\"characters\">";
	size_t prelen = strlen(pre);
	memcpy(text, pre, prelen);
	pos = prelen;

	/* First byte selects a base plane / offset for the codepoints so the
	 * fuzzer can steer which alphabet/letter-group tables get hit. */
	unsigned int base = ((unsigned int)data[0]) << 8;

	for (size_t i = 1; i < size; i++) {
		unsigned int c = base + data[i];

		/* Keep codepoints valid: avoid surrogates and control/space so we
		 * actually reach the letter path rather than being eaten as a
		 * separator. Map into letter-ish ranges but let value vary widely. */
		if (c >= 0xD800 && c <= 0xDFFF)
			c = 0x100 + (c & 0xFF);
		if (c == 0 || c == ' ' || c == '\t' || c == '\n' || c == '\r')
			c = 'a' + (c & 0x1F);
		if (c > 0x10FFFF)
			c = 0x100 + (c & 0xFFFF);

		append_utf8(text, &pos, cap, c);

		/* Separate letters with a space periodically so words stay short
		 * and the spell-word per-letter path is exercised many times,
		 * while keeping the buffer decoder-safe. */
		if ((data[i] & 0x07) == 0) {
			if (pos + 1 < cap)
				text[pos++] = ' ';
		}
	}

	/* Close the SSML tag and terminate with trailing spaces + NUL so the
	 * decoder always sees a clean word boundary and never over-reads. */
	const char *post = "</say-as>  ";
	size_t postlen = strlen(post);
	if (pos + postlen + 1 < cap) {
		memcpy(text + pos, post, postlen);
		pos += postlen;
	} else {
		/* ensure at least two trailing spaces */
		if (pos + 2 < cap) { text[pos++] = ' '; text[pos++] = ' '; }
	}
	text[pos] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	/* The anchor call: drive the (now letter-spelling) clause through the
	 * full Synthesize -> SpeakNextClause -> TranslateClause -> TranslateWord
	 * -> TranslateWord3 -> SpeakIndividualLetters -> TranslateLetter ->
	 * LookupLetter -> TranslateRules -> MatchRule -> IsLetterGroup chain. */
	espeak_Synth((const char *)text, pos + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(text);
	return 0;
}