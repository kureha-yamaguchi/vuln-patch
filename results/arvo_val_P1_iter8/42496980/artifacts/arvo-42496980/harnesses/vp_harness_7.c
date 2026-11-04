#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

/*
 * H4: string_decoder_getc_auto — auto-detect encoding with truncated
 * multibyte tails.
 *
 * Route: drive espeak_ng_Synthesize() (a public entry point NOT used by the
 * reference harness, which uses espeak_Synth) with flags espeakCHARS_AUTO |
 * espeakSSML. In CHARS_AUTO mode the decoder (text_decoder_decode_string_auto
 * / string_decoder_getc_auto) is selected; a truncated SSML tag ending in a
 * high UTF-8 lead byte ("<w\xC3", "<\xE2\x80", ...) drives ReadClause's '<'
 * tag lookahead to GetC() past the end of the heap text buffer, through the
 * auto decoder's own 'current < end' assumption and pointer arithmetic.
 *
 * We seed the auto-decoder branch by splicing a small fixed SSML-tag opener
 * ('<' + letter) in front of the fuzz bytes, so the fuzzer starts inside the
 * tag-scan dialect, and we leave the encoding flag carved from the input so
 * mutations can select CHARS_AUTO / UTF8 / 8BIT / 16BIT etc. explicitly.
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
extern int LLVMFuzzerInitialize(const int *argc, char ***argv) {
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

	/* Need at least one control byte. */
	if (size < 1)
		return 0;

	/* Carve a control byte that selects the character-encoding family and
	 * whether we prepend a tag opener. Give the fuzzer the full range so it
	 * can drive the auto decoder as well as the sibling codepage/16bit
	 * decoders through the same unchecked lookahead. */
	uint8_t ctrl = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* Select the encoding flag. espeakCHARS_AUTO is the primary target for
	 * this harness; the others are left reachable for diversity. */
	unsigned int chars_flag;
	switch (ctrl & 0x03) {
	case 0: chars_flag = espeakCHARS_AUTO;  break;
	case 1: chars_flag = espeakCHARS_UTF8;  break;
	case 2: chars_flag = espeakCHARS_8BIT;  break;
	default: chars_flag = espeakCHARS_16BIT; break;
	}

	/* Always run with SSML on so the '<' tag / '&' entity lookaheads are
	 * active, and with PHONEMES on to mirror the reference mapping. */
	unsigned int flags = chars_flag | espeakSSML | espeakPHONEMES;

	/*
	 * Build the container so the library starts inside the SSML tag-scan
	 * dialect: optionally prepend "<w" so the input begins a tag, then
	 * splice the fuzz payload (which can carry a truncated multibyte tail).
	 * The buffer is NUL-terminated; espeak derives the decoder end from
	 * strlen/size, so a payload that ends in a high lead byte reaches the
	 * post-EOF GetC in the tag scan.
	 */
	int prepend = (ctrl & 0x04) != 0;
	const char opener[2] = { '<', 'w' };
	size_t oplen = prepend ? sizeof(opener) : 0;

	size_t total = oplen + plen;
	char *str = (char *)malloc(total + 1);
	if (!str)
		return 0;
	if (oplen)
		memcpy(str, opener, oplen);
	if (plen)
		memcpy(str + oplen, payload, plen);
	str[total] = 0;

	/* Drive through the public ng-level entry point (distinct route from the
	 * reference harness's espeak_Synth). It passes an explicit size, which
	 * the auto/multibyte decoders can use to compute end. */
	espeak_ng_Synthesize(str, total + 1, 0, POS_CHARACTER, 0, flags, NULL, NULL);

	free(str);
	return 0;
}