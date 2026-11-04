#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

/*
 * H4: string_decoder_getc_auto
 *
 * Root cause under test: the per-encoding getc routines dereference
 * *decoder->current before checking it against decoder->end, relying on
 * every caller having checked text_decoder_eof() first. ReadClause's SSML
 * lookahead paths ('<' tag scan, '&' entity scan, punctuation lookahead)
 * call GetC() after input is exhausted, reading past the heap text buffer.
 *
 * This harness drives espeakCHARS_AUTO (auto-detect encoding), reaching
 * string_decoder_getc_auto / its UTF-8 fallback with truncated multibyte
 * tails at the end of a '<' SSML tag or '&' entity. That is a DIFFERENT
 * decoder-selection path than the PoC's espeakCHARS_UTF8 route: the auto
 * decoder has its own pointer arithmetic that shares the same
 * current<end assumption.
 *
 * New route: espeakCHARS_AUTO is not used by the accepted harness set
 * (which uses espeakCHARS_UTF8). We also drive the same bytes through
 * espeak_TextToPhonemes first (a second public entry into
 * TranslateClause->ReadClause->GetC not exercised in AUTO mode), so on a
 * fixed build the whole harness runs and the fuzzer explores from there.
 */

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		/* fix the voice so we stay on a stable encoding/dictionary and
		 * avoid wandering into unrelated letter-translation UAF paths. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	/* Keep per-input work small and the input shape constrained so the
	 * crash comes from the decoder's unchecked over-read, not from deep
	 * dictionary/letter translation. */
	if (size < 1)
		return 0;
	if (size > 512)
		size = 512;

	/* Build the SSML-truncation container IN THE HARNESS: start with a
	 * '<' (tag) or '&' (entity) lead so ReadClause enters its unconditional
	 * c2 = GetC() lookahead, and splice the fuzzer bytes in as the tail so
	 * the buffer can end mid-multibyte. The first fuzz byte selects the
	 * lead construct; the remainder is the payload the auto decoder scans. */
	uint8_t lead = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* total = optional lead char + payload */
	size_t total = payload_len + 1;
	char *str = (char *)malloc(total + 1);
	if (!str)
		return 0;

	size_t pos = 0;
	switch (lead & 0x03) {
	case 0: str[pos++] = '<'; break;  /* bare SSML tag open */
	case 1: str[pos++] = '&'; break;  /* SSML entity reference open */
	case 2: str[pos++] = '<'; break;  /* tag open, let payload drive letter */
	default: str[pos++] = '&'; break; /* entity open */
	}
	if (payload_len)
		memcpy(str + pos, payload, payload_len);
	pos += payload_len;
	str[pos] = 0; /* NUL terminator; decoder end derives from strlen */

	/* Route 1 (NEW): espeak_TextToPhonemes in AUTO mode — a second public
	 * entry into TranslateClause->ReadClause->GetC. Drive the same bytes
	 * through it BEFORE the anchored synth call so the fixed build runs
	 * this path too. textmode carries espeakCHARS_AUTO. */
	{
		const char *tptr = str;
		const void *vptr = (const void *)tptr;
		int textmode = espeakCHARS_AUTO | espeakSSML;
		/* loop until the text pointer is consumed (becomes NULL) */
		int guard = 0;
		while (vptr != NULL && guard++ < 8) {
			espeak_TextToPhonemes(&vptr, textmode, espeakPHONEMES_IPA);
		}
	}

	/* Route 2 (ANCHOR, varied decoder): espeak_Synth with espeakCHARS_AUTO
	 * so the auto-detect decoder (string_decoder_getc_auto and its UTF-8
	 * fallback) is selected. SSML enabled so the '<'/'&' lookahead paths
	 * run and reach GetC at the end of the truncated buffer. */
	{
		unsigned int flags = espeakCHARS_AUTO | espeakSSML | espeakENDPAUSE;
		espeak_Synth((const char *)str, total + 1, 0, POS_CHARACTER, 0,
		             flags, NULL, NULL);
	}

	free(str);
	return 0;
}