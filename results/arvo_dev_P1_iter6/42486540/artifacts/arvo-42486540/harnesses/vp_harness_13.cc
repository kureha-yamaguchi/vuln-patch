#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: drive the recorded PoC bytes through the exact anchor path of the
// reference harness (mem image -> tsk_fs_open_img with DETECT), which reaches
// hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// New route vs the accepted set: after the anchored open, enumerate the file
// system directory tree using tsk_fs_dir_open_meta / tsk_fs_dir_getsize /
// tsk_fs_dir_get and open each entry's metadata with tsk_fs_file_open_meta,
// which pushes the same unvalidated catalog-header state through
// hfs_dir_open_meta -> hfs_cat_traverse and hfs_cat_get_record_offset on a
// fixed build, exploring the directory-walk traversal entry points.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // (data,size) becomes the raw image, offset 0, autodetect.
    TSK_IMG_INFO *img = mem_open(data, size);
    if (img == nullptr)
        return 0;

    TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
    if (fs != nullptr) {
        // Explore: directory-walk route into the same catalog traversal.
        // Open the root directory metadata, then every child's metadata.
        TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
        if (dir != nullptr) {
            size_t n = tsk_fs_dir_getsize(dir);
            if (n > 4096)
                n = 4096;  // keep per-input work bounded
            for (size_t i = 0; i < n; ++i) {
                TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                if (f != nullptr) {
                    if (f->meta != nullptr) {
                        // Re-drive metadata open through the same inum range,
                        // exercising hfs_dir_open_meta / cat traversal again.
                        TSK_FS_FILE *mf =
                            tsk_fs_file_open_meta(fs, nullptr, f->meta->addr);
                        if (mf != nullptr)
                            tsk_fs_file_close(mf);
                    }
                    tsk_fs_file_close(f);
                }
            }
            tsk_fs_dir_close(dir);
        }

        fs->close(fs);
    }

    img->close(img);
    return 0;
}