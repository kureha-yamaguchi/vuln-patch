#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H6 harness: drive the UTF-8 text decoder through espeak_TextToPhonemes
 * instead of espeak_Synth. This reaches TranslateClause -> ReadClause ->
 * GetC -> text_decoder_getc -> string_decoder_getc_utf_8 via a DIFFERENT
 * public entry point (espeak_TextToPhonemes) than any accepted harness,
 * which drives the same decoder-bounds assumption along a route the fix
 * harness never exercised.
 *
 * The decoder's utf-8 getc reads *current++ for the lead byte before the
 * per-sequence bound check, and the 2/3/4-byte checks are off-by-one; a
 * short buffer ending in a multibyte lead byte reads past decoder->end.
 * We let the fuzzer own the bytes (seeded with the PoC "<w") so mutations
 * can place a trailing 0xC0/0xD0/0xE0/0xF0 at end-of-buffer.
 */

static int initialized = 0;
char *filepath = NULL;

extern int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
extern int LLVMFuzzerInitialize(const int *argc, char ***argv);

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
		initialized = 1;
	}

	/* Same bytes-to-API mapping as the reference harness: a NUL-terminated
	 * copy of the raw fuzz bytes, no re-encoding, no length prefix. The PoC
	 * "<w" is a valid seed because it is passed verbatim as the text. */
	char *str = malloc(size + 1);
	if (!str)
		return 0;
	memcpy(str, data, size);
	str[size] = 0;

	/* Carve one control byte from the tail WITHOUT clamping to a safe value:
	 * give the fuzzer a knob to force a trailing multibyte lead byte so the
	 * 2/3/4-byte branches in string_decoder_getc_utf_8 are exercised, while
	 * still leaving the base PoC bytes intact when size is small. */
	if (size >= 1) {
		/* Occasionally overwrite the final byte with a lead byte class
		 * derived from the first byte, so a mutated input can place a
		 * 0xC0/0xD0/0xE0/0xF0 right at end-of-buffer. The fuzzer controls
		 * whether this path is taken via data[0]'s low bits. */
		if ((data[0] & 0x03) == 0x03) {
			uint8_t sel = data[size - 1] & 0x03;
			uint8_t lead;
			switch (sel) {
			case 0: lead = 0xC2; break; /* 2-byte sequence */
			case 1: lead = 0xE0; break; /* 3-byte sequence */
			case 2: lead = 0xF0; break; /* 4-byte sequence */
			default: lead = 0xD0; break; /* 2-byte sequence */
			}
			str[size - 1] = (char)lead;
		}
	}

	/* Drive the decoder via espeak_TextToPhonemes: a distinct public entry
	 * that routes through TranslateClause -> ReadClause -> GetC ->
	 * text_decoder_getc over the same UTF-8 decoder. */
	const void *textptr = (const void *)str;
	int textmode = espeakCHARS_UTF8;
	int phonememode = 0x01; /* IPA / separated phonemes */

	while (textptr != NULL) {
		const char *phonemes =
			espeak_TextToPhonemes(&textptr, textmode, phonememode);
		(void)phonemes;
		/* espeak_TextToPhonemes advances textptr until the input is
		 * consumed (sets it to NULL at end). Guard against a stuck
		 * pointer so per-input work stays bounded. */
		if (phonemes == NULL)
			break;
	}

	free(str);
	return 0;
}