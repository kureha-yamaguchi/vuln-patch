#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H6: tsk_fs_open_img_decrypt autodetect loop.
//
// Anchor: feed the raw fuzz bytes to tsk_fs_open_img exactly as the reference
// harness does (mem_open over (data,size), then tsk_fs_open_img with offset 0).
// The only difference from the reference harness is the FS type passed:
// TSK_FS_TYPE_DETECT drives the autodetect dispatch loop in
// tsk_fs_open_img_decrypt, which blindly calls hfs_open on the raw image and
// reaches hfs_cat_traverse through hfs_find_highest_inum.
//
// Exploration: after the anchored open, drive the opened filesystem through a
// directory enumeration route (tsk_fs_dir_open_meta / getsize / get / close)
// which calls hfs_dir_open_meta -> hfs_cat_traverse along a different path than
// the open-time find_highest_inum traversal.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: identical byte-to-API mapping to the reference harness, but drive
  // the autodetect dispatcher (TSK_FS_TYPE_DETECT) so hfs_open runs inside the
  // FS_OPENERS loop of tsk_fs_open_img_decrypt.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);

  if (fs != nullptr) {
    // Explore a distinct route into the catalog traversal region via directory
    // enumeration (hfs_dir_open_meta -> hfs_cat_traverse). Walk the root dir
    // and a couple of fuzz-chosen inodes so mutations can steer which node and
    // which record offsets get parsed.
    TSK_INUM_T addrs[3];
    addrs[0] = fs->root_inum;

    // Carve two extra inode numbers from the input tail, giving libFuzzer the
    // full range (do not clamp to "safe" values).
    TSK_INUM_T a1 = 0, a2 = 0;
    if (size >= 8) {
      a1 = (TSK_INUM_T)data[size - 1]
         | ((TSK_INUM_T)data[size - 2] << 8)
         | ((TSK_INUM_T)data[size - 3] << 16)
         | ((TSK_INUM_T)data[size - 4] << 24);
    }
    if (size >= 16) {
      a2 = (TSK_INUM_T)data[size - 5]
         | ((TSK_INUM_T)data[size - 6] << 8)
         | ((TSK_INUM_T)data[size - 7] << 16)
         | ((TSK_INUM_T)data[size - 8] << 24);
    }
    addrs[1] = a1;
    addrs[2] = a2;

    for (int i = 0; i < 3; ++i) {
      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addrs[i]);
      if (dir != nullptr) {
        size_t n = tsk_fs_dir_getsize(dir);
        for (size_t j = 0; j < n; ++j) {
          TSK_FS_FILE *f = tsk_fs_dir_get(dir, j);
          if (f != nullptr)
            tsk_fs_file_close(f);
        }
        tsk_fs_dir_close(dir);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}