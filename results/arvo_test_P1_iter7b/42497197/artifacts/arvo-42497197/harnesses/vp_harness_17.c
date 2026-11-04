#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * Append codepoint c to buf (at *len) as well-formed, complete UTF-8.
 * Always emits all continuation bytes, so the text decoder never sees a
 * truncated multibyte sequence (which is what triggers the unrelated
 * string_decoder_getc_utf_8 over-read). cap is the usable capacity.
 */
static void emit_utf8(char *buf, size_t *len, size_t cap, unsigned int c)
{
	char tmp[4];
	int n;

	if (c == 0)
		c = '?'; /* never embed a premature NUL into the content */

	if (c < 0x80) {
		tmp[0] = (char)c; n = 1;
	} else if (c < 0x800) {
		tmp[0] = (char)(0xC0 | (c >> 6));
		tmp[1] = (char)(0x80 | (c & 0x3F));
		n = 2;
	} else if (c < 0x10000) {
		/* avoid surrogate range so the codepoint is valid UTF-8 */
		if (c >= 0xD800 && c <= 0xDFFF)
			c = 0x2022;
		tmp[0] = (char)(0xE0 | (c >> 12));
		tmp[1] = (char)(0x80 | ((c >> 6) & 0x3F));
		tmp[2] = (char)(0x80 | (c & 0x3F));
		n = 3;
	} else {
		if (c > 0x10FFFF)
			c = 0x1F600;
		tmp[0] = (char)(0xF0 | (c >> 18));
		tmp[1] = (char)(0x80 | ((c >> 12) & 0x3F));
		tmp[2] = (char)(0x80 | ((c >> 6) & 0x3F));
		tmp[3] = (char)(0x80 | (c & 0x3F));
		n = 4;
	}

	/* only emit if the whole sequence fits (no partial multibyte at end) */
	if (*len + (size_t)n > cap)
		return;
	memcpy(buf + *len, tmp, n);
	*len += (size_t)n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* select a voice so the global translator is non-NULL */
		if (espeak_SetVoiceByName("en") != EE_OK)
			return 0;
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * H3 route: drive SpeakIndividualLetters -> TranslateLetter -> LookupLetter.
	 * We wrap the fuzz-derived codepoints in an SSML <say-as> block that forces
	 * character-by-character spelling, so each (possibly multibyte) letter is
	 * handed to LookupLetter, which builds single_letter[10] via utf8_out and
	 * writes single_letter[len+2]/single_letter[3+len] assuming len is small.
	 * Multibyte letters stress that fixed-length assumption and feed an
	 * under-bounded word into TranslateRules -> MatchRule -> IsLetterGroup.
	 *
	 * Reaching LookupLetter through espeak_Synth's spell-characters SSML path
	 * is a route no accepted harness takes (they use espeak_TextToPhonemes).
	 */
	static const char prefix[] = "<say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as>";

	/* content capacity: generous, each byte becomes at most a 4-byte codepoint */
	size_t content_cap = size * 4 + 16;
	size_t cap = sizeof(prefix) - 1 + content_cap + sizeof(suffix) - 1 + 1;
	char *buf = (char *)malloc(cap);
	if (!buf)
		return 0;

	size_t len = 0;
	memcpy(buf + len, prefix, sizeof(prefix) - 1);
	len += sizeof(prefix) - 1;

	size_t content_limit = len + content_cap;

	/*
	 * Carve codepoints from the fuzz bytes. The first byte selects how the
	 * remaining bytes are grouped into codepoints (1..4 source bytes each),
	 * giving the fuzzer explicit control over the multibyte width that
	 * stresses LookupLetter's fixed single_letter[10] buffer.
	 */
	unsigned int width_sel = data[0];
	size_t i = 1;

	while (i < size && len < content_limit) {
		unsigned int c;
		unsigned int mode = (width_sel + i) & 3u;

		if (mode == 0 || i + 1 >= size) {
			c = data[i];
			i += 1;
		} else if (mode == 1 || i + 2 >= size) {
			c = ((unsigned int)(data[i] & 0x07) << 8) |
			    (unsigned int)data[i + 1];
			if (c < 0x80) c += 0x80; /* force at least 2-byte */
			i += 2;
		} else if (mode == 2) {
			c = ((unsigned int)(data[i] & 0x0F) << 12) |
			    ((unsigned int)data[i + 1] << 4) |
			    (unsigned int)(data[i + 2] & 0x0F);
			if (c < 0x800) c += 0x800; /* force at least 3-byte */
			i += 3;
		} else {
			if (i + 3 >= size) {
				c = data[i];
				i += 1;
			} else {
				c = ((unsigned int)(data[i] & 0x07) << 16) |
				    ((unsigned int)data[i + 1] << 8) |
				    (unsigned int)data[i + 2];
				if (c < 0x10000) c += 0x10000; /* force 4-byte */
				if (c > 0x10FFFF) c = 0x1F600;
				i += 4;
			}
		}

		emit_utf8(buf, &len, content_limit, c);
	}

	memcpy(buf + len, suffix, sizeof(suffix) - 1);
	len += sizeof(suffix) - 1;
	buf[len] = 0;

	/*
	 * Pass the content length (NOT length+1): espeak decodes until the NUL
	 * terminator, and since every emitted multibyte sequence is complete and
	 * well-formed, the decoder never scans past the terminator.
	 */
	espeak_Synth(buf, len, 0, POS_CHARACTER, 0,
	             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);

	free(buf);
	return 0;
}