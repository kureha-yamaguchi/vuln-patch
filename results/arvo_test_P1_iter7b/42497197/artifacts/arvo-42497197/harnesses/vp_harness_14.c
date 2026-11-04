#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * Harness H3: LookupLetter sibling-bug probe.
 *
 * Root cause under analysis: IsLetterGroup / MatchRule / LookupLetter make
 * unbounded length assumptions about the word buffer and the per-letter
 * single_letter[10] scratch buffer when spelling individual (multibyte)
 * characters.
 *
 * Route: espeak_Synth (public anchor) with an input word forced into the
 * "spell individual letters" path by prefixing it with the SSML
 * <say-as interpret-as="characters"> directive, so TranslateWord3 ->
 * SpeakIndividualLetters -> TranslateLetter -> LookupLetter is driven with
 * the fuzzed (possibly high-codepoint multibyte) bytes.
 *
 * IMPORTANT ordering/ownership notes learned from prior rejected harnesses:
 *   - Must select a voice (espeak_Initialize with "en") and provide a data
 *     path before synth, or espeak_Initialize calls exit().
 *   - Must pass the exact allocated length to espeak_Synth, NOT length+1,
 *     to avoid driving the UTF-8 decoder one byte past the buffer (an
 *     unrelated decoder over-read). The reference harness allocates size+1
 *     and passes size+1; here we NUL-terminate and pass the true string
 *     length (strlen based) so the decoder never reads past our data.
 *   - Keep the PoC bytes-to-API mapping: raw (data,size) bytes are UTF-8
 *     text spliced verbatim into the clause.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		/* Initialise synchronous audio output + voice loading once. */
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0)
		return 0;
	/* Keep per-input work small/fast. */
	if (size > 4096)
		size = 4096;

	/*
	 * Build a container that forces the spell-individual-letters branch.
	 * We wrap the fuzzed bytes in an SSML say-as characters directive so
	 * the clause is routed through SpeakIndividualLetters -> TranslateLetter
	 * -> LookupLetter, which is the H3 target region. The fuzzer's mutations
	 * of the raw bytes supply the multibyte / high-codepoint "letters" that
	 * exercise the single_letter[10] and word-pointer length assumptions.
	 */
	static const char prefix[] =
		"<say-as interpret-as=\"characters\">";
	static const char suffix[] =
		"</say-as>";

	size_t plen = sizeof(prefix) - 1;
	size_t slen = sizeof(suffix) - 1;

	/*
	 * Copy the raw fuzz bytes verbatim between the prefix and suffix, but
	 * strip embedded NUL bytes so the synthesizer sees the whole payload as
	 * one clause (a NUL would truncate the C string early). This keeps the
	 * PoC bytes mapping intact for any non-NUL seed byte.
	 */
	char *text = (char *)malloc(plen + size + slen + 1);
	if (text == NULL)
		return 0;

	size_t pos = 0;
	memcpy(text + pos, prefix, plen);
	pos += plen;

	for (size_t i = 0; i < size; i++) {
		unsigned char c = data[i];
		if (c == 0)
			c = ' '; /* avoid premature string termination */
		text[pos++] = (char)c;
	}

	memcpy(text + pos, suffix, slen);
	pos += slen;
	text[pos] = 0; /* NUL terminate */

	/*
	 * Pass the exact byte length of the NUL-terminated string (pos),
	 * NOT pos+1 — handing the UTF-8 decoder a length that includes or
	 * exceeds the terminator is what caused the unrelated decoder
	 * over-reads in prior harnesses. espeak accepts a size argument; pos
	 * is the content length and the buffer has a terminator at text[pos].
	 */
	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	espeak_Synth((const char *)text, pos, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(text);
	return 0;
}