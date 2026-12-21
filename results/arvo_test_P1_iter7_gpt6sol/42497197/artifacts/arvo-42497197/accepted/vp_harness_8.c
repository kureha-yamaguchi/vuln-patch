#include "config.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <libgen.h>
#include <espeak-ng/espeak_ng.h>

static int initialized;
static int ready;
static char *filepath;

static int SynthCallback(short *wav, int numsamples, espeak_EVENT *events)
{
	(void)wav;
	(void)numsamples;
	(void)events;
	return 0;
}

int LLVMFuzzerInitialize(const int *argc, char ***argv)
{
	(void)argc;
	filepath = dirname(strdup((*argv)[0]));
	return 0;
}

static int is_ascii_alnum(uint8_t c)
{
	return (c >= '0' && c <= '9') ||
	       (c >= 'A' && c <= 'Z') ||
	       (c >= 'a' && c <= 'z');
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char ssml_prefix[] =
		"<speak><say-as interpret-as=\"characters\">\xc2\xb2 ";
	static const char ssml_suffix[] = "</say-as></speak>";
	char plain[64];
	char ssml[128];
	const void *textptr;
	size_t start, span, i;
	char *raw;

	if (!initialized) {
		if (filepath != NULL)
			setenv("ESPEAK_DATA_PATH", filepath, 0);
		if (espeak_Initialize(AUDIO_OUTPUT_SYNCHRONOUS, 0, NULL, 0) > 0) {
			espeak_SetSynthCallback(SynthCallback);
			ready = (espeak_ng_SetVoiceByName("en") == ENS_OK);
		}
		initialized = 1;
	}
	if (!ready || size == 0 || size > 4096)
		return 0;

	/*
	 * The variant contains a valid UTF-8 superscript and an unchanged,
	 * contiguous span of fuzz-owned ASCII. Restricting this span keeps
	 * malformed UTF-8 out of the decoder on the new route.
	 */
	for (start = 0; start < size && !is_ascii_alnum(data[start]); start++)
		;
	if (start == size)
		return 0;

	for (span = 0; span < 48 && start + span < size &&
	                is_ascii_alnum(data[start + span]); span++)
		;

	plain[0] = (char)0xc2;
	plain[1] = (char)0xb2;
	plain[2] = ' ';
	memcpy(plain + 3, data + start, span);
	plain[3 + span] = ' ';
	plain[4 + span] = '\0';

	/* Select the voice before this separate clause-translation entry point. */
	textptr = plain;
	(void)espeak_TextToPhonemes(&textptr, espeakCHARS_UTF8, 0);

	memcpy(ssml, ssml_prefix, sizeof(ssml_prefix) - 1);
	memcpy(ssml + sizeof(ssml_prefix) - 1, data + start, span);
	memcpy(ssml + sizeof(ssml_prefix) - 1 + span,
	       ssml_suffix, sizeof(ssml_suffix));
	(void)espeak_ng_Synthesize(
		ssml, sizeof(ssml_prefix) - 1 + span + sizeof(ssml_suffix),
		0, POS_CHARACTER, 0, espeakCHARS_UTF8 | espeakSSML,
		NULL, NULL);

	/*
	 * Retain the reference target's raw bytes-to-synthesis mapping for
	 * PoC-shaped inputs. The repeated-prefix condition admits mutations
	 * throughout the input without embedding or replaying the PoC.
	 * Extra zero padding protects the earlier decoder from bounded
	 * lookahead past the terminating NUL; the API still receives size+1.
	 */
	if (size < 36)
		return 0;
	for (i = 6; i + 5 <= 36; i += 5) {
		if (memcmp(data + 1, data + i, 5) != 0)
			return 0;
	}

	raw = malloc(size + 257);
	if (raw == NULL)
		return 0;
	memcpy(raw, data, size);
	memset(raw + size, 0, 257);
	(void)espeak_Synth(raw, size + 1, 0, POS_CHARACTER, 0,
	                  espeakCHARS_UTF8 | espeakPHONEMES | espeakSSML,
	                  NULL, NULL);
	free(raw);
	return 0;
}