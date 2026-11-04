#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H4: string_decoder_getc_auto
 *
 * Route: espeak_Synth(text, size, ..., espeakCHARS_AUTO | espeakSSML)
 *
 * Root cause under test: the per-encoding getc routines dereference
 * *decoder->current before checking it against decoder->end, relying on
 * every caller having checked text_decoder_eof() first. ReadClause's SSML
 * lookahead paths ('<' tag scan, '&' entity scan) call GetC() after the
 * input is exhausted. In espeakCHARS_AUTO mode the auto decoder tries UTF-8
 * and falls back to the codepage decoder on invalid/truncated sequences,
 * sharing the same unchecked 'current < end' assumption but with its own
 * pointer arithmetic. A truncated SSML tag ending in a high/lead byte such
 * as "<w\xC3" or "<w\xE2\x80" exercises the auto-decoder's branch.
 *
 * This harness opens a NEW route by selecting espeakCHARS_AUTO (the reference
 * harness and accepted siblings use espeakCHARS_UTF8), forcing the auto
 * detector / codepage fallback path through the same post-EOF over-read.
 *
 * We deliberately prepend a short SSML tag opener so the fuzzer starts
 * inside the right dialect, and we keep the voice as the default so that
 * we drive the decoder stage, not the deep letter-translation/dictionary
 * logic (the unrelated LookupDict2 UAF). We disable PHONEMES too.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);
extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Need at least a selector byte plus some payload. */
	if (size < 1)
		return 0;

	/*
	 * Carve one control byte that selects which "auto" container we build
	 * around the fuzz payload. We do NOT clamp it to a safe value -- the
	 * whole byte range is given to the fuzzer. Low bits choose a truncated
	 * multibyte lead to splice at the tail of the SSML tag so the auto
	 * decoder's UTF-8-or-codepage branch sees a short/invalid tail exactly
	 * at end-of-buffer.
	 */
	uint8_t sel = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/*
	 * Build the container in the harness:
	 *   "<" + payload + optional truncated multibyte lead byte(s)
	 * so the input ends in the middle of an SSML tag with a dangling
	 * UTF-8 lead, which is exactly the shape that trips the auto decoder's
	 * unchecked *current read past end.
	 */
	/* up to 3 trailing truncated lead bytes */
	size_t tail_n = 0;
	uint8_t tail[3];
	switch (sel & 0x03) {
	case 0: /* 2-byte lead, truncated (no tail) */
		tail[0] = 0xC3;
		tail_n = 1;
		break;
	case 1: /* 3-byte lead, one tail present, one missing */
		tail[0] = 0xE2; tail[1] = 0x80;
		tail_n = 2;
		break;
	case 2: /* 4-byte lead, truncated */
		tail[0] = 0xF0; tail[1] = 0x9F; tail[2] = 0x98;
		tail_n = 3;
		break;
	default: /* no synthetic tail: let the raw payload end the tag */
		tail_n = 0;
		break;
	}

	/* "<" prefix (1) + payload + tail + NUL */
	size_t bufsize = 1 + plen + tail_n + 1;
	char *str = (char *)malloc(bufsize);
	if (!str)
		return 0;

	size_t ix = 0;
	/* Only prepend '<' when the fuzzer hasn't already supplied one, so
	 * mutations that grow a full tag still reach ProcessSsmlTag paths. */
	if (plen == 0 || payload[0] != '<')
		str[ix++] = '<';

	memcpy(str + ix, payload, plen);
	ix += plen;
	if (tail_n) {
		memcpy(str + ix, tail, tail_n);
		ix += tail_n;
	}
	str[ix] = 0;

	/*
	 * NEW ROUTE: espeakCHARS_AUTO drives the auto-detect decoder
	 * (string_decoder_getc_auto / codepage fallback), not the plain
	 * espeakCHARS_UTF8 path the reference harness uses. SSML enabled so
	 * the '<' tag lookahead calls GetC() after EOF. PHONEMES disabled to
	 * keep per-input work small and to avoid steering into the deep
	 * dictionary/letter-translation subsystem.
	 */
	int synth_flags = espeakCHARS_AUTO | espeakSSML;

	/* Pass (text, size) the same way the reference harness does: the
	 * NUL-terminated buffer and its length including the terminator. */
	espeak_Synth((char *)str, ix + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}