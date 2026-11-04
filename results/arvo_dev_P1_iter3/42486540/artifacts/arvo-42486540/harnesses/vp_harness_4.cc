#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H1: hfs_cat_get_record_offset — reached via tsk_fs_path2inum, a public
// entry point that none of the accepted harnesses drive. path2inum walks
// the catalog B-tree through hfs_cat_get_record_offset -> hfs_cat_traverse,
// using the same node[nodesize - (rec+1)*2] record-offset indexing that is
// the root cause of the known OOB read. By carving the lookup path from the
// fuzz bytes we give the record-offset reader attacker-controlled key
// material, exercising a different caller of the shared traversal loop.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2)
        return 0;

    // Carve a small prefix to steer the lookup path; the rest is the image.
    // We keep the image bytes starting at offset 0 for mem_open so the PoC's
    // byte->API mapping (whole buffer = HFS image) stays intact, and derive
    // the path string separately from the same bytes.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
    if (fs == nullptr) {
        img->close(img);
        return 0;
    }

    // Build a NUL-terminated path from the fuzz bytes. Use the trailing bytes
    // of the input so mutations of the PoC vary the catalog key traversal.
    // Clamp path length but keep the content attacker-controlled (no sanitising
    // of the key material itself).
    size_t path_len = size < 64 ? size : 64;
    char *path = (char *) malloc(path_len + 2);
    if (path != nullptr) {
        // Ensure it looks like an absolute path so path2inum descends into
        // the catalog starting at the root directory.
        path[0] = '/';
        size_t j = 1;
        for (size_t i = 0; i < path_len && j < path_len + 1; ++i) {
            unsigned char c = data[i];
            // Turn raw bytes into path components, keeping byte-derived names.
            if (c == 0)
                c = '_';
            path[j++] = (char) c;
        }
        path[j] = '\0';

        TSK_INUM_T result = 0;
        // Route 1: direct catalog key lookup -> hfs_cat_get_record_offset.
        (void) tsk_fs_path2inum(fs, path, &result, nullptr);

        // Route 2: re-entrant lookup using only the raw (non-slash-prefixed)
        // carved bytes to exercise a different key comparison path.
        if (path_len >= 1) {
            char *path2 = (char *) malloc(path_len + 1);
            if (path2 != nullptr) {
                size_t k = 0;
                for (size_t i = 0; i < path_len; ++i) {
                    unsigned char c = data[i];
                    if (c == 0 || c == '/')
                        c = 'a';
                    path2[k++] = (char) c;
                }
                path2[k] = '\0';
                TSK_INUM_T result2 = 0;
                (void) tsk_fs_path2inum(fs, path2, &result2, nullptr);
                free(path2);
            }
        }

        free(path);
    }

    fs->close(fs);
    img->close(img);
    return 0;
}