#include "config.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <wchar.h>

#include <espeak-ng/espeak_ng.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

char *filepath = NULL;

extern int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/*
 * H2: string_decoder_getc_wchar.
 *
 * Root cause: the string decoders in encoding.c dereference decoder->current
 * without first checking current < end, relying on ReadClause's callers to have
 * verified Eof() before every GetC().  ReadClause violates that by doing several
 * GetC() in a row (SSML tag scan, post-loop c2 = GetC(), look-ahead) without an
 * Eof() check, driving the decoder one unit past the input buffer.
 *
 * The PoC used the UTF-8 decoder (espeakCHARS_UTF8).  This harness exercises the
 * SAME unchecked look-ahead, but through the wchar_t decoder
 * (string_decoder_getc_wchar, reached via espeakCHARS_WCHAR).  A fix that only
 * guarded the UTF-8 path or the char* copy would miss the 4-byte over-read on a
 * wchar_t buffer.
 *
 * Mapping to API:
 *   - Anchor call: raw bytes as a NUL-terminated char* with
 *     espeakCHARS_UTF8|espeakSSML (keeps the recorded PoC valid as a seed).
 *   - Exploration: reinterpret the same fuzz bytes as a wchar_t array and feed
 *     them through the WCHAR decoder with SSML enabled so the '<' tag scanner and
 *     '&' entity scanner run and look past end.
 *
 * We deliberately steer away from the unrelated LookupDict2 use-after-free by
 * using a fresh, consistent voice selection and not driving letter/dictionary
 * translator-switch heavy content: we keep a single fixed voice, and keep per
 * input cheap.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size == 0 || size > (1 << 16))
		return 0;

	/* ---- Anchor: keep the reference harness bytes-to-API mapping. ---- */
	{
		char *str = malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			espeak_Synth((char *)str, size + 1, 0, POS_CHARACTER, 0,
			             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
			free(str);
		}
	}

	/* ---- Exploration: H2, the wchar_t decoder path. ----
	 *
	 * Build a wchar_t buffer directly out of the fuzz bytes (no transcoding),
	 * NUL-terminated.  The number of wchar_t units is carved from the raw byte
	 * count; the content is entirely fuzzer-controlled so it can place a '<',
	 * '&' or punctuation at the very last unit and make ReadClause look one
	 * wchar_t past the end.
	 */
	{
		size_t nbytes = size & ~((size_t)(sizeof(wchar_t) - 1)); /* whole units */
		size_t nunits = nbytes / sizeof(wchar_t);

		/* Need at least one unit to have a meaningful look-ahead target. */
		if (nunits > 0) {
			/* +1 for terminating 0 wchar_t */
			wchar_t *wbuf = malloc((nunits + 1) * sizeof(wchar_t));
			if (wbuf) {
				memcpy(wbuf, data, nunits * sizeof(wchar_t));
				wbuf[nunits] = 0;

				/* Pass byte length for size arg (unused in sync mode).
				 * POS_CHARACTER with position 0 keeps skip logic inert;
				 * flags select the WCHAR decoder and enable the SSML
				 * tag/entity scanners that drive the unchecked GetC
				 * look-ahead at end-of-buffer. */
				espeak_Synth((void *)wbuf,
				             nunits * sizeof(wchar_t) + sizeof(wchar_t),
				             0, POS_CHARACTER, 0,
				             espeakCHARS_WCHAR | espeakSSML, NULL, NULL);

				free(wbuf);
			}
		}
	}

	return 0;
}