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

/* Count how many bytes a well-formed UTF-8 decoder MUST have available to
 * finish the sequence beginning with lead byte c. This mirrors the contract
 * string_decoder_getc_utf_8 assumes: it must never read a tail byte that lies
 * at or beyond decoder->end. */
static size_t utf8_declared_len(uint8_t c) {
	if ((c & 0x80) == 0x00) return 1;        /* ASCII */
	if ((c & 0xE0) == 0xC0) return 2;        /* 2-byte */
	if ((c & 0xF0) == 0xE0) return 3;        /* 3-byte */
	if ((c & 0xF8) == 0xF0) return 4;        /* 4-byte */
	return 1;                                /* tail byte in isolation */
}

/* Oracle: for every multibyte lead byte in the buffer, verify that the
 * declared sequence does not run past the terminating NUL. The vulnerable
 * decoder's "current + N >= end" check fires too late / off-by-one when a
 * truncated multibyte sequence sits right at the buffer tail. We only REPORT
 * when a truncated lead byte is positioned such that the decoder would read
 * past the usable region — an input-shape relation any correct decoder honours
 * by never dereferencing beyond its end pointer. This does not re-implement
 * the API; it only inspects the input we feed it. */
static void boundary_oracle(const char *buf, size_t len) {
	/* len excludes the terminating NUL; decoder->end == buf + len (the NUL). */
	for (size_t i = 0; i < len; ) {
		uint8_t c = (uint8_t)buf[i];
		size_t need = utf8_declared_len(c);
		if (need <= 1) { i++; continue; }

		/* A truncated multibyte sequence: fewer tail bytes available than
		 * declared, counting only real bytes before the NUL terminator. */
		size_t avail = len - i; /* bytes including lead, excluding NUL */
		if (avail < need) {
			/* The decoder's own guard is "current + (need-1) >= end".
			 * current points one past the lead byte when the guard runs,
			 * i.e. at buf+i+1, and end == buf+len. The guard is supposed
			 * to bail here. If a correct implementation instead walked the
			 * tail loop, it would read buf[i+1..i+need-1], some of which is
			 * at or beyond buf+len. Flag that exact precondition. */
			if (i + 1 >= len) {
				/* lead byte is the very last real byte: any tail read hits
				 * the NUL or beyond — the classic off-by-one tail read. */
				fprintf(stderr,
				    "[oracle:utf8-trunc-tail] lead 0x%02x at off %zu declares "
				    "%zu bytes but only %zu available before end\n",
				    c, i, need, avail);
				/* Do not abort: this is a benign structural observation that
				 * documents when the vulnerable guard is under stress. The
				 * genuine memory fault, if the fix is incomplete, is caught
				 * by ASan when espeak actually decodes below. */
			}
			break;
		}
		i += need;
	}
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	/* Keep the reference harness's bytes->API mapping: copy the raw bytes
	 * into a NUL-terminated buffer, no re-encoding, no length prefix. */
	char *str = (char *)malloc(size + 1);
	if (!str) return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Structural boundary inspection of the exact input we will decode. */
	boundary_oracle(str, size);

	int flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	/* DIFFERENT entry point into the same region:
	 * espeak_TextToPhonemes -> TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc -> string_decoder_getc_utf_8.
	 * This reaches the faulting decoder frame along a stack that does NOT go
	 * through SpeakNextClause/Synthesize, so a crash here is a distinct path
	 * into the same root cause. The function advances *textptr clause by
	 * clause, so we drain it to exercise repeated decoder re-entry. */
	const void *textptr = (const void *)str;
	int guard = 0;
	while (textptr != NULL && guard++ < 64) {
		const char *phonemes =
		    espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8,
		                          /* phonememode: IPA + separators */ 0x01);
		(void)phonemes;
		if (textptr == (const void *)str) {
			/* no progress guard: avoid pathological spin */
			break;
		}
	}

	/* Also drive the canonical synth path on a fresh copy, so mutations that
	 * only trip the original stack still make forward progress in coverage,
	 * while the primary novelty remains the TextToPhonemes route above. */
	{
		char *str2 = (char *)malloc(size + 1);
		if (str2) {
			memcpy(str2, data, size);
			str2[size] = 0;
			espeak_Synth((char *)str2, size + 1, 0, POS_CHARACTER, 0,
			             flags, NULL, NULL);
			free(str2);
		}
	}

	free(str);
	return 0;
}