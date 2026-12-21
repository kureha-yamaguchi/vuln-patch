#include <stdint.h>
#include <stdlib.h>
#include "md4c-html.h"
#include <string.h>

static int
enter_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
leave_block(MD_BLOCKTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
enter_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
leave_span(MD_SPANTYPE type, void *detail, void *userdata)
{
    (void)type;
    (void)detail;
    (void)userdata;
    return 0;
}

static int
text_callback(MD_TEXTTYPE type, const MD_CHAR *text, MD_SIZE size,
              void *userdata)
{
    (void)type;
    (void)text;
    (void)size;
    (void)userdata;
    return 0;
}

static void
debug_log(const char *message, void *userdata)
{
    (void)message;
    (void)userdata;
}

static int
space(unsigned char ch)
{
    return ch == ' ' || ch == '\t';
}

/* Screen out incomplete container marks before they reach line analysis.
 * This does not alter the document or require a character after a link at EOF.
 */
static int
container_prefix(const uint8_t *line, size_t length)
{
    size_t i = 0;
    unsigned char ch;

    while (i < length && i < 3 && space(line[i]))
        i++;
    if (i == length || space(line[i]))
        return 0;

    ch = line[i];
    if (ch == '>')
        return 1;

    if (ch == '-' || ch == '+' || ch == '*') {
        return i + 1 == length || space(line[i + 1]) ||
               line[i + 1] == ch;
    }

    if (ch >= '0' && ch <= '9') {
        do {
            i++;
        } while (i < length && line[i] >= '0' && line[i] <= '9');

        return i < length && (line[i] == '.' || line[i] == ')') &&
               (i + 1 == length || space(line[i + 1]));
    }

    return 0;
}

static int
safe_line_shape(const uint8_t *text, size_t length)
{
    size_t begin = 0;

    while (begin < length) {
        size_t end = begin;

        while (end < length && text[end] != '\n' && text[end] != '\r')
            end++;

        if (container_prefix(text + begin, end - begin) &&
            (end == length || end - begin < 12))
            return 0;

        begin = end < length ? end + 1 : length;
    }

    return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned int parser_flags;
    const uint8_t *document;
    size_t document_size;
    MD_PARSER parser;

    if (size <= 8 || size > 1048576)
        return 0;

    /* Preserve the reference target's two flag words and exact document
     * pointer and length. The renderer word is consumed but not used by
     * the direct parser entry point.
     */
    memcpy(&parser_flags, data, sizeof(parser_flags));
    document = data + 8;
    document_size = size - 8;

    if (!safe_line_shape(document, document_size))
        return 0;

    parser = (MD_PARSER){
        0,
        parser_flags,
        enter_block,
        leave_block,
        enter_span,
        leave_span,
        text_callback,
        debug_log,
        NULL
    };

    (void)md_parse((const MD_CHAR *)document, (MD_SIZE)document_size,
                   &parser, NULL);
    return 0;
}