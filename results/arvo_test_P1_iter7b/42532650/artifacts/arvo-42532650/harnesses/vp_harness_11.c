#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <gpac/filters.h>
#include <gpac/constants.h>

/*
 * H6: gf_filter_connect_source.
 *
 * Route: build an in-harness "filelist" text container whose entry is a
 * long-scheme rtsp URL. Loading it via gf_fs_load_source wires up the
 * filelist filter, which on process calls filelist_load_next ->
 * gf_filter_connect_source -> gf_fs_load_source_dest_internal ->
 * ... -> rtpin_initialize -> rtpin_rtsp_new -> gf_rtsp_session_new ->
 * RTSP_UnpackURL (the unbounded schema[10] copy).
 *
 * The fuzzer owns the embedded rtsp URL scheme (the bytes before ':'), so
 * mutations can drive the over-long-scheme overflow through this front door
 * which no accepted harness exercises.
 */

static void ensure_init(void)
{
    static int inited = 0;
    if (!inited) {
        gf_sys_init(GF_MemTrackerNone, NULL);
        inited = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1) return 0;

    /* Build a filelist container text. The filelist filter reads a plain
     * text file, one URL per line. We splice the fuzz bytes directly as the
     * URL so the scheme (text before ':') is fuzzer-controlled. We prefix
     * with "rtsph://" only as a hint but let the fuzzer override via the
     * raw bytes being used as the whole line. */

    /* Copy fuzz bytes into a NUL-terminated buffer, stripping embedded NULs
     * and newlines so the whole thing stays a single filelist entry. */
    char *line = (char *) malloc(size + 1);
    if (!line) return 0;
    size_t j = 0;
    for (size_t i = 0; i < size; i++) {
        unsigned char c = data[i];
        if (c == 0 || c == '\n' || c == '\r') continue;
        line[j++] = (char) c;
    }
    line[j] = 0;

    /* Write the filelist container to a temp file. */
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_fl.%d.txt", (int) getpid());
    FILE *fp = fopen(filename, "wb");
    if (!fp) { free(line); return 0; }

    /* filelist expects URLs; emit the fuzzer-controlled line as the entry. */
    fwrite(line, 1, j, fp);
    fputc('\n', fp);
    fclose(fp);
    free(line);

    GF_Err e = GF_OK;
    GF_FilterSession *fs = gf_fs_new_defaults(0);
    if (!fs) { remove(filename); return 0; }

    /* Force the filelist filter so the text container is interpreted as a
     * playlist, driving filelist_load_next -> gf_filter_connect_source. */
    char srcargs[512];
    snprintf(srcargs, sizeof(srcargs), "flist:floop=0:srcs=%s", filename);

    GF_Filter *flist = gf_fs_load_source(fs, srcargs, NULL, NULL, &e);
    if (!flist) {
        /* fall back: load the raw file (filelist registered for .txt) */
        gf_fs_load_source(fs, filename, NULL, NULL, &e);
    }

    gf_fs_run(fs);
    gf_fs_del(fs);

    remove(filename);
    return 0;
}