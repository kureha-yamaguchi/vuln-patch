#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>

#include <espeak-ng/espeak_ng.h>

/*
 * H2 harness: GetC / AnnouncePunctuation path into string_decoder_getc_utf_8.
 *
 * Root cause: the UTF-8 string decoder reads *current++ for the lead byte
 * before checking bounds, and its 2/3/4-byte checks (current + N >= end) are
 * off-by-one, so a buffer ending in a multibyte lead byte reads one byte past
 * the heap allocation.
 *
 * This harness drives the SAME decoder past the main ReadClause loop via the
 * punctuation-announcement path: we prefix the fuzz payload with a punctuation
 * character (one of the clause/announce-triggering bytes) so AnnouncePunctuation
 * is reached, which calls GetC again after the main loop has nearly exhausted
 * the buffer. The fuzzer owns the trailing bytes (which select the 2/3/4-byte
 * UTF-8 branch and how close to end-of-buffer the lead byte sits).
 *
 * Bytes-to-API mapping follows the reference harness exactly: the payload is
 * copied into a malloc(size+1) NUL-terminated buffer and passed straight to
 * espeak_Synth as UTF-8 with SSML+PHONEMES flags, so the recorded 2-byte PoC
 * remains a valid seed.
 */

static int initialized = 0;
char *filepath = NULL;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events) {
	(void) wav;
	(void) numsamples;
	(void) events;
	return 0;
}

extern int LLVMFuzzerInitialize(const int* argc, char*** argv)
{
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

/* Punctuation bytes that drive the clause / AnnouncePunctuation path. */
static const char announce_punct[] = {
	'.', ',', '?', '!', ';', ':', '(', ')', '-', '"'
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!initialized) {
		setenv("ESPEAK_DATA_PATH", filepath, 0);
		espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0);
		espeak_SetSynthCallback(SynthCallback);
		initialized = 1;
	}

	if (size < 1)
		return 0;

	/*
	 * Carve a selector byte from the front of the fuzz input to pick which
	 * punctuation character prefixes the payload. The rest of (data, size)
	 * is the raw payload -- its trailing bytes (a bare 0xC0/0xD0/0xE0/0xF0
	 * lead byte near end-of-buffer) are what reach the unhardened past-end
	 * read in string_decoder_getc_utf_8 via GetC/AnnouncePunctuation.
	 *
	 * We do NOT clamp the trailing bytes: give libFuzzer the whole range.
	 */
	unsigned char sel = data[0];
	char punct = announce_punct[sel % (sizeof(announce_punct))];

	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/*
	 * Build the container: [some word text][punct][fuzzed tail].
	 *
	 * A short alnum word before the punctuation ensures the main ReadClause
	 * loop accumulates a word, then hits punctuation, then AnnouncePunctuation
	 * issues another GetC over the (nearly exhausted) decoder buffer -- the
	 * sibling route into the off-by-one UTF-8 branch.
	 */
	const char prefix[] = "a";
	size_t prefix_len = sizeof(prefix) - 1;

	size_t total = prefix_len + 1 /*punct*/ + payload_len;
	char *str = malloc(total + 1);
	if (!str)
		return 0;

	size_t off = 0;
	memcpy(str + off, prefix, prefix_len);
	off += prefix_len;
	str[off++] = punct;
	if (payload_len)
		memcpy(str + off, payload, payload_len);
	off += payload_len;
	str[off] = 0; /* NUL terminate like the reference harness */

	int synth_flags = espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML;

	espeak_Synth((char *) str, total + 1, 0, POS_CHARACTER, 0,
	             synth_flags, NULL, NULL);

	free(str);
	return 0;
}