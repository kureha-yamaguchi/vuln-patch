#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3: LookupLetter sibling-bug probe.
 *
 * Root cause: IsLetterGroup / MatchRule / LookupLetter make unbounded
 * assumptions about the bytes before/after the current character in a word,
 * and LookupLetter builds single_letter[10] with utf8_out(letter,...) then
 * writes single_letter[len+2], single_letter[3+len] trusting that a decoded
 * letter fits in that fixed 10-byte buffer.
 *
 * Route: espeak_Synth (same bytes-to-API mapping as the reference harness)
 * with the word forced into "spell each letter individually" mode via the
 * SSML <say-as interpret-as="characters"> container, so every character in
 * the fuzz payload reaches TranslateWord3 -> SpeakIndividualLetters ->
 * TranslateLetter -> LookupLetter along a path the reference harness's
 * generic driving does not reliably take.
 *
 * We splice the raw fuzz bytes (already UTF-8, same construction as the
 * reference harness: copy + NUL terminate, pass size+1) into the field that
 * matters: the text inside the say-as element. We do NOT clamp or re-encode
 * the controlling bytes; libFuzzer mutations freely produce multibyte /
 * high-codepoint sequences inside that element.
 *
 * Only the public API is called. The library is initialised once with the
 * espeak-ng-data path (same as the reference harness) so initialisation does
 * not fail, and a voice is selected before synthesis so the global translator
 * is non-NULL. We never free library-owned state and never call exit/abort.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Make sure a voice (and thus the global translator) is selected so
		 * the dictionary/letter-group code is actually driven and we don't
		 * dereference a NULL translator. "en" matches the PoC dialect. */
		espeak_ng_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep per-input work bounded. */
	if (size > (1u << 18))
		return 0;

	/* Build the say-as(characters) container around the raw fuzz payload so
	 * every carved character is spelled individually, forcing the
	 * TranslateLetter -> LookupLetter path. The payload bytes are spliced in
	 * verbatim (no length prefix, no re-encoding) exactly as the reference
	 * harness passes (data,size) to espeak_Synth. */
	static const char pre[]  = "<say-as interpret-as=\"characters\">";
	static const char post[] = "</say-as>";
	const size_t prelen  = sizeof(pre) - 1;
	const size_t postlen = sizeof(post) - 1;

	size_t total = prelen + size + postlen;
	char *str = (char *)malloc(total + 1);
	if (str == NULL)
		return 0;

	memcpy(str, pre, prelen);
	if (size)
		memcpy(str + prelen, data, size);
	memcpy(str + prelen + size, post, postlen);
	str[total] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	espeak_Synth((char *)str, total + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}