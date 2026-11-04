#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep per-input work small and steer away from the dictionary /
	 * letter-translation subsystem (the unrelated LookupDict2 UAF).
	 * We build an SSML-shaped text that ends in the middle of a '<' tag
	 * with a truncated multibyte UTF-8 tail, so the espeakCHARS_AUTO
	 * auto-detect decoder (text_decoder_decode_string_auto ->
	 * string_decoder_getc_auto path) is driven to read past the buffer
	 * through ReadClause's post-EOF GetC in the tag-scan branch.
	 *
	 * The container is built in-harness: a fixed '<' lead so the SSML
	 * tag path is taken, then a letter (so c2 is iswalpha and the tag
	 * scan loop is entered), then the fuzzed payload which can carry a
	 * truncated 2/3/4-byte UTF-8 lead at the very end. */

	if (size < 1)
		return 0;

	/* Cap payload to keep executions fast and avoid feeding long
	 * translatable word runs into the dictionary stage. */
	size_t pay = size;
	if (pay > 24)
		pay = 24;

	/* carve one byte to choose the trailing truncated-lead flavour */
	uint8_t sel = data[0];
	const uint8_t *body = data + 1;
	size_t bodylen = pay - 1;

	/* Build: '<' + 'w' + body + (optional truncated multibyte lead) */
	size_t cap = 2 + bodylen + 3 + 1;
	char *str = (char *)malloc(cap);
	if (!str)
		return 0;

	size_t ix = 0;
	str[ix++] = '<';
	str[ix++] = 'w';
	if (bodylen > 0) {
		memcpy(str + ix, body, bodylen);
		ix += bodylen;
	}

	/* Append a truncated multibyte lead byte at the very end so the
	 * auto decoder tries a 2/3/4-byte sequence that runs off the end.
	 * These are the controlling tails for the auto-detect fallback. */
	switch (sel & 0x03) {
	case 0:
		str[ix++] = (char)0xC3; /* 2-byte lead, missing tail */
		break;
	case 1:
		str[ix++] = (char)0xE2; /* 3-byte lead */
		str[ix++] = (char)0x80; /* one tail, still truncated */
		break;
	case 2:
		str[ix++] = (char)0xF0; /* 4-byte lead */
		str[ix++] = (char)0x9F;
		str[ix++] = (char)0x98; /* truncated */
		break;
	case 3:
	default:
		/* no appended tail; the tag simply ends with no '>' */
		break;
	}

	/* NOTE: espeak treats the input buffer by its NUL terminator for
	 * multibyte decode; but with a truncated high byte at the end, the
	 * decoder's end pointer (derived from strlen/size) sits right at the
	 * lookahead, which is exactly the over-read condition. Do NOT place a
	 * '>' so the tag scan never terminates cleanly. Terminate the C
	 * string anyway (the library needs it), but the trailing high byte
	 * forms the truncated multibyte tail just before it. */
	str[ix] = 0;

	/* Route in through espeak_ng_Synthesize (a public entry point no
	 * accepted harness calls) with espeakCHARS_AUTO so the auto-detect
	 * decoder path is selected, plus espeakSSML so the '<' tag lookahead
	 * branch in ReadClause is active. We deliberately do NOT set
	 * espeakPHONEMES and keep the body short to minimise driving the
	 * dictionary / letter-translation stage. */
	unsigned int flags = espeakCHARS_AUTO | espeakSSML | espeakENDPAUSE;
	unsigned int uid = 0;

	espeak_ng_Synthesize((const void *)str, ix + 1, 0, POS_CHARACTER, 0,
	                     flags, &uid, NULL);

	free(str);
	return 0;
}