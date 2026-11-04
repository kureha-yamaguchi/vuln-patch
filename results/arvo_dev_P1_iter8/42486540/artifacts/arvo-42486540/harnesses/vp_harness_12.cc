#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

// H7: tsk_fs_open_img_decrypt via TSK_FS_TYPE_DETECT.
// The recorded PoC bytes are passed unchanged to the auto-detect opener loop,
// so detection may pick HFS (anchor) or, under mutation that flips the volume
// magic, a different opener (NTFS/FAT/EXT/ISO9660/UFS/YAFFS2/APFS) that walks
// its own on-disk structures with the same "trust the header size/count" class
// of assumption. We also directly exercise sibling openers that no accepted
// harness reaches, driving the same bytes through each.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // ---- Route 1: auto-detect open (anchor + sibling-dialect route) ----
    // Keep the reference harness's byte-to-API mapping EXACTLY: the raw
    // (data,size) buffer becomes the image, offset 0. Only the ftype differs
    // (DETECT), which routes execution through tsk_fs_open_img_decrypt's
    // opener loop -- the frame assigned to this harness.
    {
        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = nullptr;
            try {
                fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
            } catch (...) {
                fs = nullptr;
            }
            if (fs != nullptr) {
                // Drive the detected filesystem a little deeper so, on a fixed
                // build where the open no longer overflows, the fuzzer has
                // somewhere to go.
                try {
                    TSK_FS_DIR *dir =
                        tsk_fs_dir_open_meta(fs, fs->root_inum);
                    if (dir != nullptr) {
                        size_t n = tsk_fs_dir_getsize(dir);
                        for (size_t i = 0; i < n && i < 64; ++i) {
                            TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
                            if (f != nullptr)
                                tsk_fs_file_close(f);
                        }
                        tsk_fs_dir_close(dir);
                    }
                } catch (...) {
                    // fall through to cleanup
                }
                try {
                    fs->close(fs);
                } catch (...) {
                }
            }
            try {
                img->close(img);
            } catch (...) {
            }
        }
    }

    // ---- Route 2: explicit sibling openers on the same bytes ----
    // These are the other callees of tsk_fs_open_img_decrypt's opener loop.
    // Each makes its own header-trust assumptions; call them directly (in
    // "test" mode, as the loop does) so the fuzzer can reach a sibling
    // overflow without needing the detect loop to pick exactly that type.
    // No accepted harness calls these functions.
    {
        struct Opener {
            TSK_FS_INFO *(*open)(TSK_IMG_INFO *, TSK_OFF_T,
                                 TSK_FS_TYPE_ENUM, uint8_t);
            TSK_FS_TYPE_ENUM type;
        };
        static const Opener openers[] = {
            { ntfs_open,    TSK_FS_TYPE_NTFS_DETECT    },
            { fatfs_open,   TSK_FS_TYPE_FAT_DETECT     },
            { ext2fs_open,  TSK_FS_TYPE_EXT_DETECT     },
            { ffs_open,     TSK_FS_TYPE_FFS_DETECT     },
            { yaffs2_open,  TSK_FS_TYPE_YAFFS2_DETECT  },
            { iso9660_open, TSK_FS_TYPE_ISO9660_DETECT },
        };
        const size_t nop = sizeof(openers) / sizeof(openers[0]);

        // Use one byte of the input to choose which sibling opener to try
        // this run, so each execution is cheap but across runs the fuzzer
        // covers every dialect. Give the selector the full byte range.
        size_t sel = (size_t)data[0] % nop;

        TSK_IMG_INFO *img = mem_open(data, size);
        if (img != nullptr) {
            TSK_FS_INFO *fs = nullptr;
            try {
                fs = openers[sel].open(img, 0, openers[sel].type, 1);
            } catch (...) {
                fs = nullptr;
            }
            if (fs != nullptr) {
                try {
                    fs->close(fs);
                } catch (...) {
                }
            }
            try {
                img->close(img);
            } catch (...) {
            }
        }
    }

    return 0;
}