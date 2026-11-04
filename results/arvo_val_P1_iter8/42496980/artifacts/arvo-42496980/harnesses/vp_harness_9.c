#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * H4: string_decoder_getc_auto — auto-detect encoding with truncated
 * multibyte tails.
 *
 * Root cause: the per-encoding getc routines dereference *decoder->current
 * before checking it against decoder->end, relying on callers having first
 * checked text_decoder_eof(). ReadClause's SSML lookahead paths ('<' tag,
 * '&' entity) call GetC() after the input is exhausted. In espeakCHARS_AUTO
 * mode the auto decoder tries UTF-8 and falls back to a codepage decoder;
 * the shared 'current < end' assumption and its own pointer arithmetic are
 * reached when a truncated SSML tag ends in a high byte such as "<w\xC3".
 *
 * Route taken that differs from the UTF-8 reference harness:
 *   - synthesis flags built with espeakCHARS_AUTO (instead of CHARS_UTF8),
 *     so Synthesize -> text_decoder_decode_string_multibyte selects the
 *     auto decoder and string_decoder_getc_auto is exercised;
 *   - the harness emits a fixed "<" tag-open header and splices truncated
 *     multibyte lead bytes from the fuzz input into the tail, so the fuzzer
 *     starts inside the SSML tag-scan dialect at the buffer end.
 *
 * To avoid the unrelated LookupDict2 use-after-free in the dictionary/letter
 * translation subsystem, we keep the clause short and dominated by SSML
 * markup / high bytes so the input-decoding stage (the region under study)
 * is driven but deep letter-by-letter dictionary translation is not pushed.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/* Keep per-input work small and bounded so we stay fast and so the
	 * clause stays in the input-decoding region rather than diving deep
	 * into letter/dictionary translation. */
	size_t payload = size;
	if (payload > 48)
		payload = 48;

	/*
	 * Build the SSML tag-scan container IN THE HARNESS:
	 *   '<' opens an SSML tag; a following letter makes ReadClause enter
	 *   the tag-scan loop (c1 = c2; while(!Eof() ...) c1 = GetC()).
	 *   We then splice the fuzz payload, which the fuzzer can mutate into
	 *   truncated multibyte tails ("\xC3", "\xE2\x80", "\xF0\x9F\x98") that
	 *   end exactly at the heap buffer end, triggering the post-EOF over-read
	 *   through the auto decoder.
	 *
	 * Layout: "<" + first_payload_byte_as_letter? We keep the raw first
	 * byte so the fuzzer owns the full range; ReadClause only enters the
	 * tag branch when the byte after '<' is '/', alpha, '!' or '?', but we
	 * give the fuzzer the whole byte range and let its mutations find it.
	 */
	size_t total = 1 + payload;
	char *str = (char *)malloc(total + 1);
	if (!str)
		return 0;

	str[0] = '<';
	memcpy(str + 1, data, payload);
	str[total] = 0;

	/*
	 * espeakCHARS_AUTO selects the auto-detect decoder path
	 * (string_decoder_getc_auto). espeakSSML enables the '<' tag and '&'
	 * entity lookahead paths that call GetC() after EOF.
	 *
	 * Note: espeak_Synth takes a length including the terminating NUL in
	 * the reference harness mapping; we keep that same construction so the
	 * decoder's end is derived the same way.
	 */
	int synth_flags = espeakCHARS_AUTO | espeakSSML;

	espeak_Synth((const char *)str, total + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}