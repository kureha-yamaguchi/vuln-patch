#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <libgen.h>

#include "config.h"
#include <espeak-ng/espeak_ng.h>
#include <espeak-ng/speak_lib.h>

static int initialized = 0;
static char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void)wav; (void)numsamples; (void)events;
	return 0;
}

int LLVMFuzzerInitialize(const int *argc, char ***argv) {
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Number of bytes a UTF-8 lead byte announces (1..4), or 0 if invalid lead. */
static int utf8_seq_len(unsigned char c) {
	if (c < 0x80) return 1;
	if ((c & 0xE0) == 0xC0) return 2;
	if ((c & 0xF0) == 0xE0) return 3;
	if ((c & 0xF8) == 0xF0) return 4;
	return 0;
}

/*
 * Copy src into dst as *strictly validated* UTF-8:
 *  - only well-formed sequences are kept;
 *  - any invalid lead byte or truncated/invalid continuation sequence is
 *    dropped (never emitted and never half-emitted), which is exactly what
 *    keeps the library's UTF-8 decoder from reading past the terminator.
 * Returns number of bytes written (not counting NUL).
 */
static size_t sanitize_utf8(const uint8_t *src, size_t n, char *dst, size_t dcap) {
	size_t i = 0, o = 0;
	while (i < n && o + 4 < dcap) {
		unsigned char c = src[i];
		int len = utf8_seq_len(c);
		if (len == 0) { i++; continue; }              /* invalid lead: skip */
		if (len == 1) {
			if (c == 0) { i++; continue; }            /* no embedded NUL */
			dst[o++] = (char)c; i++;
			continue;
		}
		if (i + (size_t)len > n) break;               /* truncated tail: stop */
		int ok = 1;
		for (int k = 1; k < len; k++) {
			if ((src[i + k] & 0xC0) != 0x80) { ok = 0; break; }
		}
		if (!ok) { i++; continue; }                   /* bad continuation */
		for (int k = 0; k < len; k++) dst[o++] = (char)src[i + k];
		i += len;
	}
	dst[o] = 0;
	return o;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath ? filepath : ".", 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) < 0)
			return 0;
		espeak_SetSynthCallback(SynthCallback);
		/* Select a voice so the global translator is non-NULL for every path. */
		espeak_SetVoiceByName("en");
		initialized = 1;
	}

	if (size < 1) return 0;

	/* H3 route: force the single-letter spelling path (TranslateLetter ->
	 * LookupLetter), where LookupLetter builds single_letter[10] from
	 * utf8_out(letter,...) and writes single_letter[len+2]/[3+len], assuming
	 * the multibyte letter length fits the fixed buffer. We feed complete,
	 * high-codepoint multibyte letters spelled individually.
	 *
	 * SSML <say-as interpret-as="characters"> drives SpeakIndividualLetters,
	 * which calls TranslateLetter for each character in the word. */

	/* Build a clean, self-terminating UTF-8 payload from the fuzz bytes. */
	size_t cap = size * 2 + 64;
	char *payload = (char *)malloc(cap);
	if (!payload) return 0;
	size_t plen = sanitize_utf8(data, size, payload, cap);

	/* If nothing survived validation, there is nothing to spell. */
	if (plen == 0) { free(payload); return 0; }

	/* Wrap the validated text so each codepoint is spelled individually.
	 * The whole assembled string is itself valid UTF-8 (ASCII markup +
	 * validated payload), so the decoder never sees a truncated sequence. */
	const char *pre = "<say-as interpret-as=\"characters\">";
	const char *post = "</say-as>";
	size_t tcap = strlen(pre) + plen + strlen(post) + 2;
	char *text = (char *)malloc(tcap);
	if (!text) { free(payload); return 0; }

	size_t off = 0;
	memcpy(text + off, pre, strlen(pre));  off += strlen(pre);
	memcpy(text + off, payload, plen);     off += plen;
	memcpy(text + off, post, strlen(post)); off += strlen(post);
	text[off] = 0;

	int synth_flags = espeakCHARS_UTF8 | espeakSSML;

	/* Pass the exact byte count INCLUDING the terminating NUL, matching the
	 * allocated length so the decoder is never told the buffer is longer than
	 * it is. */
	espeak_Synth(text, off + 1, 0, POS_CHARACTER, 0, synth_flags, NULL, NULL);

	free(text);
	free(payload);
	return 0;
}