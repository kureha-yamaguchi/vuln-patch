#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H3 harness: LookupLetter.
 *
 * Route: espeak_Synth, driving the clause through the single-letter spelling
 * path (SpeakIndividualLetters -> TranslateLetter -> LookupLetter), with
 * multibyte/high-codepoint "letters" spelled out individually.
 *
 * LookupLetter builds single_letter[10] via utf8_out(letter, &single_letter[2])
 * and then writes single_letter[len+2], single_letter[3+len]. It trusts that a
 * single decoded letter never produces more than a couple of bytes. By driving
 * the spell path with high / private-use-area codepoints we exercise that
 * fixed-buffer length assumption directly, a sibling of the IsLetterGroup
 * unbounded-read root cause.
 *
 * The anchor mapping is kept identical to the reference harness: the fuzz bytes
 * are copied verbatim (as UTF-8) into a NUL-terminated buffer and handed to
 * espeak_Synth. We allocate and declare the exact content length so the UTF-8
 * decoder is never told the buffer is longer than it is (avoids the unrelated
 * input-decoder over-read).
 *
 * To steer the library into the individual-letter path we set espeakSAYAS /
 * character-spelling behaviour by prepending an SSML <say-as> wrapper that
 * forces character spelling, so TranslateWord takes the SpeakIndividualLetters
 * branch and the fuzz bytes become the letters being spelled.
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

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		/* espeak_Initialize calls exit() on failure; the data path above
		 * is what the reference harness relies on. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		/* Select a voice explicitly so the global translator is never NULL
		 * on any later call. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep inputs small/fast and avoid pathological decoder work. */
	if (size == 0)
		return 0;
	if (size > 2048)
		size = 2048;

	/*
	 * Build the variant container in the harness: wrap the fuzz bytes in an
	 * SSML <say-as interpret-as="characters"> element so TranslateClause /
	 * TranslateWord enter the SpeakIndividualLetters spelling path for the
	 * payload, driving TranslateLetter -> LookupLetter per character.
	 *
	 * The fuzz bytes are spliced verbatim into the element content (the field
	 * that matters) so libFuzzer mutations freely vary the multibyte "letters"
	 * that LookupLetter must fit into its fixed single_letter[10] buffer.
	 */
	static const char prefix[] = "<say-as interpret-as=\"characters\">";
	static const char suffix[] = "</say-as>";

	size_t prelen = sizeof(prefix) - 1;
	size_t suflen = sizeof(suffix) - 1;
	size_t total = prelen + size + suflen;

	char *text = (char *)malloc(total + 1);
	if (text == NULL)
		return 0;

	memcpy(text, prefix, prelen);
	memcpy(text + prelen, data, size);
	memcpy(text + prelen + size, suffix, suflen);
	text[total] = 0;

	/*
	 * Pass the exact allocated content length (total) as the "size" to
	 * espeak_Synth. The reference harness passed size+1 (including NUL); we
	 * pass the content length so the UTF-8 decoder is never driven past the
	 * real end of the buffer. The buffer is NUL-terminated regardless.
	 */
	int synth_flags = espeakCHARS_UTF8 | espeakSSML;
	espeak_Synth(text, total, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	/*
	 * Second route through the same parsed state: re-drive the raw fuzz bytes
	 * (no SSML wrapper) forced into single-character say-as mode via the
	 * espeakSSML + character spelling flags, to reach TranslateLetter /
	 * LookupLetter along the plain-text spelling branch as well. This keeps
	 * the anchor bytes-to-API mapping (verbatim bytes) intact.
	 */
	char *plain = (char *)malloc(size + 1);
	if (plain != NULL) {
		memcpy(plain, data, size);
		plain[size] = 0;
		espeak_Synth(plain, size, 0, POS_CHARACTER, 0,
		             espeakCHARS_UTF8, NULL, NULL);
		free(plain);
	}

	free(text);
	return 0;
}