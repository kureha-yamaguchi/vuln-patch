#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <MagickCore/MagickCore.h>

/*
 * H2: parse_dict sibling bug probe.
 *
 * Root cause: the Type 1 font dictionary parser trusts count/length tokens
 * (/CharStrings N, /Subrs N, /Encoding N array, RD/-| binary lengths) read
 * from the font blob without validating them against the actual remaining
 * bytes in the stream. parse_dict dispatches dictionary keywords and reads
 * the same count tokens before handing off, so an oversized /Subrs or
 * /Encoding count drives the same over-read as the original /CharStrings PoC.
 *
 * Route: BlobToImage() on an "mvg:" container whose drawn font points at a
 * second, attacker-controlled Type 1 font blob written to a temp file. We
 * build the MVG wrapper ourselves and splice the fuzz bytes into the Type 1
 * dictionary's count fields so the fuzzer starts inside the Type 1 dialect.
 *
 * We carve the controlling count tokens from the fuzz bytes explicitly and
 * hand libFuzzer the whole numeric range (no clamping to safe values).
 */

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        MagickCoreGenesis((char *) NULL, MagickFalse);
        inited = 1;
    }
}

/* Write a blob to a temp file, return a malloc'd path (caller frees), or NULL. */
static char *write_temp_font(const unsigned char *buf, size_t len)
{
    char template[] = "/tmp/t1fontXXXXXX";
    int fd = mkstemp(template);
    if (fd < 0)
        return NULL;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w <= 0)
            break;
        off += (size_t) w;
    }
    close(fd);
    char *path = (char *) malloc(sizeof(template));
    if (path == NULL)
        return NULL;
    memcpy(path, template, sizeof(template));
    return path;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    /* Need a few bytes to carve the controlling count tokens. */
    if (size < 8)
        return 0;

    /*
     * Carve two 32-bit counts straight from the fuzz input. These become the
     * /Subrs and /Encoding count tokens in the Type 1 dictionary. Full range:
     * no clamping -> the fuzzer can declare counts far beyond the blob size.
     */
    uint32_t subrs_count =
        ((uint32_t) data[0]) | ((uint32_t) data[1] << 8) |
        ((uint32_t) data[2] << 16) | ((uint32_t) data[3] << 24);
    uint32_t enc_count =
        ((uint32_t) data[4]) | ((uint32_t) data[5] << 8) |
        ((uint32_t) data[6] << 16) | ((uint32_t) data[7] << 24);

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    /*
     * Build a Type 1 PFA font body. We emit the fixed magic/header that makes
     * FreeType's Type 1 driver take the dictionary branch, then splice the
     * fuzzer-controlled count tokens into /Encoding and /Subrs, and append the
     * remaining fuzz bytes as the (deliberately truncated) dictionary tail so
     * parse_dict reads counts that outrun the real stream.
     */
    char header[512];
    int hn = snprintf(header, sizeof(header),
        "%%!PS-AdobeFont-1.0: FuzzFont 001.001\n"
        "11 dict begin\n"
        "/FontType 1 def\n"
        "/FontMatrix [0.001 0 0 0.001 0 0] def\n"
        "/FontName /FuzzFont def\n"
        "/Encoding %u array\n"
        "dup 0 /space put\n"
        "readonly def\n"
        "/Private 4 dict dup begin\n"
        "/Subrs %u array\n"
        "dup 0 10 RD ",
        (unsigned) enc_count, (unsigned) subrs_count);
    if (hn < 0)
        return 0;

    size_t font_cap = (size_t) hn + payload_len + 64;
    unsigned char *font = (unsigned char *) malloc(font_cap);
    if (font == NULL)
        return 0;

    size_t fn = 0;
    memcpy(font + fn, header, (size_t) hn);
    fn += (size_t) hn;
    /* Deliberately truncated: declared counts outrun these appended bytes. */
    memcpy(font + fn, payload, payload_len);
    fn += payload_len;

    char *font_path = write_temp_font(font, fn);
    free(font);
    if (font_path == NULL)
        return 0;

    /*
     * Build the MVG container that selects the attacker font via draw_info->font
     * and triggers the metrics/render path -> GetTypeMetrics -> RenderFreetype
     * -> FT_Open_Face -> T1_Open_Face -> parse_dict.
     */
    char mvg[1024];
    int mn = snprintf(mvg, sizeof(mvg),
        "push graphic-context\n"
        "viewbox 0 0 200 80\n"
        "font '%s'\n"
        "font-size 20\n"
        "text 5,40 'Ag'\n"
        "pop graphic-context\n",
        font_path);
    if (mn < 0) {
        remove(font_path);
        free(font_path);
        return 0;
    }

    /* Prefix with the mvg: coder magic so BlobToImage dispatches to the MVG reader. */
    const char *magic = "mvg:";
    size_t blob_len = strlen(magic) + (size_t) mn;
    char *blob = (char *) malloc(blob_len + 1);
    if (blob == NULL) {
        remove(font_path);
        free(font_path);
        return 0;
    }
    memcpy(blob, magic, strlen(magic));
    memcpy(blob + strlen(magic), mvg, (size_t) mn);
    blob[blob_len] = '\0';

    ExceptionInfo *exception = AcquireExceptionInfo();
    ImageInfo *image_info = AcquireImageInfo();
    CopyMagickString(image_info->magick, "MVG", MagickPathExtent);

    Image *image = BlobToImage(image_info, blob, blob_len, exception);
    if (image != (Image *) NULL)
        image = DestroyImageList(image);

    image_info = DestroyImageInfo(image_info);
    exception = DestroyExceptionInfo(exception);

    free(blob);
    remove(font_path);
    free(font_path);

    return 0;
}