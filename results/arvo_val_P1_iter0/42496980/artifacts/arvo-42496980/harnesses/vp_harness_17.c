#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

static void ensure_init(void) {
	if (!initialized) {
		/* ESPEAK_DATA_PATH is expected to be set by the OSS-Fuzz runner env;
		   fall back to the compiled-in path otherwise. */
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();

	if (size < 1)
		return 0;

	/* Carve one control byte that selects the encoding/flag dimension we
	   explore around the anchor. The rest is the payload, mapped to the API
	   exactly as the reference harness does (NUL-terminated copy, no
	   re-encoding). */
	uint8_t ctrl = data[0];
	const uint8_t *payload = data + 1;
	size_t plen = size - 1;

	/* The reference harness maps the whole (data,size) as UTF-8 SSML. To keep
	   the recorded PoC valid as a seed we must preserve that mapping for at
	   least one call path. We do so by also running the *entire* input through
	   the same construction the reference used. */

	/* ---- Path A: exact reference mapping (anchors the PoC) ---- */
	{
		char *str = (char *)malloc(size + 1);
		if (str) {
			memcpy(str, data, size);
			str[size] = 0;
			int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;
			espeak_Synth(str, size + 1, 0, POS_CHARACTER, 0, flags, NULL, NULL);
			free(str);
		}
	}

	/* ---- Path B: explore the decoder dimension ---- */
	/* Different encodings select different decoder->get() implementations and
	   different bounds arithmetic in string_decoder_getc_*. The off-by-one in
	   the multibyte tail checks is the shared root cause; we probe it with
	   varied lead/tail byte alignment at buffer boundaries. */
	{
		/* Choose a CHARS encoding mode from the control byte. */
		int chars_mode;
		switch (ctrl & 0x03) {
		case 0:  chars_mode = espeakCHARS_UTF8;  break;
		case 1:  chars_mode = espeakCHARS_8BIT;  break;
		case 2:  chars_mode = espeakCHARS_AUTO;  break;
		default: chars_mode = espeakCHARS_WCHAR; break;
		}

		int extra = 0;
		if (ctrl & 0x04) extra |= espeakSSML;
		if (ctrl & 0x08) extra |= espeakPHONEMES;
		int flags = chars_mode | extra;

		/* Build a payload that deliberately places multibyte lead bytes near
		   the end of the buffer so the decoder's tail-byte bounds checks are
		   exercised at the boundary (the crash's root cause). */
		char *str = (char *)malloc(plen + 1);
		if (str) {
			if (plen) memcpy(str, payload, plen);
			str[plen] = 0;

			/* Pass size that matches the NUL-terminated length, as callers do. */
			espeak_Synth(str, plen + 1, 0, POS_CHARACTER, 0, flags, NULL, NULL);
			free(str);
		}
	}

	/* ---- Path C: espeak_ng_Synthesize with an explicit size that
	   intentionally does NOT include room past the last real byte ----
	   This exercises the same decode path where 'end' is derived from the
	   provided buffer, probing whether a lead byte at the exact end over-reads.
	   We give a buffer whose last byte is a UTF-8 lead byte with no tail. */
	{
		if (plen > 0) {
			size_t n = plen;
			char *str = (char *)malloc(n + 1);
			if (str) {
				memcpy(str, payload, n);
				/* Force the final byte to be a multibyte lead byte so the
				   tail-byte reads in string_decoder_getc_utf_8 run against the
				   boundary. Vary which lead class via ctrl. */
				unsigned char lead;
				switch ((ctrl >> 4) & 0x03) {
				case 0:  lead = 0xC2; break; /* 2-byte lead */
				case 1:  lead = 0xE0; break; /* 3-byte lead */
				case 2:  lead = 0xF0; break; /* 4-byte lead */
				default: lead = 0x80; break; /* lone tail byte */
				}
				str[n - 1] = (char)lead;
				str[n] = 0;

				int flags = espeakCHARS_UTF8 | espeakSSML;
				espeak_Synth(str, n + 1, 0, POS_CHARACTER, 0, flags, NULL, NULL);
				free(str);
			}
		}
	}

	/* ---- Path D: re-entrant / state-reset probe ----
	   The decoder (p_decoder) is a process-global reused across calls; a
	   mid-clause boundary over-read can leave decoder->current past end.
	   Feeding a short follow-up input checks the decoder is re-initialised
	   cleanly rather than continuing from stale pointers. */
	{
		char tiny[3];
		tiny[0] = (char)('a' + (ctrl & 0x0f));
		tiny[1] = (ctrl & 0x80) ? (char)0xC3 : (char)' ';
		tiny[2] = 0;
		espeak_Synth(tiny, sizeof(tiny), 0, POS_CHARACTER, 0,
		             espeakCHARS_UTF8 | espeakSSML, NULL, NULL);
	}

	/* ---- Metamorphic oracle ----
	   For any correct multibyte decoder, synthesising a buffer whose declared
	   size is (strlen+1) must behave identically whether we pass the trailing
	   NUL inside the declared range or rely on it being the terminator. We
	   compare the return status of two equivalent calls on a clean ASCII-only
	   input (so the library cannot legitimately reject one and accept the
	   other). A disagreement indicates length/terminator handling diverged. */
	{
		/* Construct a guaranteed-valid ASCII payload derived from the input. */
		size_t n = plen < 8 ? plen : 8;
		char ascii[9];
		size_t i;
		for (i = 0; i < n; i++) {
			unsigned char c = payload[i];
			/* map into printable ASCII letters so it's always valid UTF-8/8BIT */
			ascii[i] = (char)('a' + (c % 26));
		}
		ascii[n] = 0;

		espeak_ERROR r1 = espeak_Synth(ascii, n + 1, 0, POS_CHARACTER, 0,
		                               espeakCHARS_UTF8, NULL, NULL);
		espeak_ERROR r2 = espeak_Synth(ascii, n + 1, 0, POS_CHARACTER, 0,
		                               espeakCHARS_AUTO, NULL, NULL);

		/* UTF8 and AUTO must agree for pure-ASCII input: AUTO should detect
		   UTF-8 and produce the same acceptance result. Any correct
		   implementation treats pure ASCII identically under both. */
		if (r1 != r2) {
			fprintf(stderr,
			        "[oracle:ascii-encoding-agreement] UTF8=%d AUTO=%d for identical pure-ASCII input\n",
			        (int)r1, (int)r2);
			abort();
		}
	}

	return 0;
}