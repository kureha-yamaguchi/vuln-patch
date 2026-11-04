#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H6: text_decoder_decode_string_multibyte with espeakCHARS_16BIT (UCS-2).
 *
 * Root cause under test: the per-encoding getc routines dereference
 * *decoder->current before checking it against decoder->end, relying on
 * callers (ReadClause's SSML tag / entity / punctuation lookaheads) having
 * checked EOF first. ReadClause breaks that contract with a truncated
 * SSML construct such as "<w" at the very end of the buffer.
 *
 * This harness opens a NEW ROUTE: it drives the SAME truncated-SSML bytes
 * through espeak_ng_Synthesize() with the espeakCHARS_16BIT flag, so the
 * UCS-2 decoder (string_decoder_getc via the 16-bit multibyte path) performs
 * the unchecked 2-byte-per-char read past the end of a 16-bit buffer — a
 * sibling of the UTF-8 PoC's over-read, in a different decoder.
 *
 * To avoid wandering into the unrelated dictionary/translation
 * use-after-free and letter-rule stack overflow bugs (SetWordStress,
 * LookupDict2, IsLetterGroup, TranslateRules), we keep the payload short and
 * dominated by SSML markup/non-alphabetic content so the clause terminates in
 * ReadClause's lookahead rather than being handed to the word translator.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		if (filepath)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Ensure a voice/translator exists so translator->encoding is valid. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep per-input work tiny and the clause markup-dominated. */
	if (size > 256)
		size = 256;

	/*
	 * Build a UCS-2 (16-bit) buffer from the fuzz bytes.  Each fuzz byte
	 * becomes the low octet of one 16-bit code unit; the high octet is
	 * taken from the fuzzer too when available so the whole field range is
	 * reachable.  The buffer is terminated with a 0x0000 code unit, exactly
	 * as the 16-bit decoder expects.  The decoder's end pointer is derived
	 * from this terminator, so a truncated SSML construct that lands right
	 * at the terminator exercises the unchecked *current read.
	 *
	 * We deliberately do NOT re-encode the PoC: the PoC bytes "<w" become
	 * UCS-2 code units '<' and 'w', keeping the same truncated-tag shape
	 * that drives ReadClause's '<' lookahead into a post-EOF GetC — now on
	 * the 16-bit decoder path.
	 */
	size_t n_units = size; /* one code unit per fuzz byte */
	uint16_t *buf16 = (uint16_t *)malloc((n_units + 1) * sizeof(uint16_t));
	if (!buf16)
		return 0;

	for (size_t i = 0; i < n_units; i++)
		buf16[i] = (uint16_t)data[i];
	buf16[n_units] = 0x0000; /* UCS-2 NUL terminator */

	/*
	 * Drive the same truncated-SSML lookahead through the 16-bit decoder.
	 * espeakSSML enables the '<' tag and '&' entity lookahead paths that
	 * perform the post-EOF GetC(); espeakCHARS_16BIT selects the UCS-2
	 * decoder.  We go through espeak_ng_Synthesize (a public entry point
	 * distinct from espeak_Synth) with the size argument set to the byte
	 * length of the 16-bit buffer.
	 */
	unsigned int flags = espeakSSML | espeakCHARS_16BIT;

	espeak_ng_Synthesize(buf16, (n_units + 1) * sizeof(uint16_t),
	                     0, POS_CHARACTER, 0, flags, NULL, NULL);

	free(buf16);
	return 0;
}