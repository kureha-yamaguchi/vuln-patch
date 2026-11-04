#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H7: tsk_fs_open_img_decrypt auto-detect loop route.
//
// Anchor: feed the raw (data,size) image to tsk_fs_open_img(img, 0,
// TSK_FS_TYPE_DETECT) EXACTLY as the reference harness does for FSTYPE ==
// TSK_FS_TYPE_DETECT. That reproduces the HFS+ catalog B-tree overflow when the
// PoC bytes are present (hfs_open is one of the openers the detect loop runs).
//
// Explore: the detect path runs EVERY filesystem opener (ntfs/fat/ext/ffs/
// yaffs2/iso9660/apfs) on the same bytes. Mutations of the PoC that flip the
// volume magic steer a *different* opener into consuming the bytes and walking
// its own on-disk structures, where the same "header field is a trustworthy
// size/count" assumption may overflow in a sibling parser. We do not name the
// individual openers (they are not declared in the public headers) — we reach
// them through the real public auto-detect API.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Primary route: auto-detect. Same byte-to-API mapping as the reference
  // harness (raw image, offset 0), but driving the detection loop that fans
  // the bytes out to every filesystem opener, including hfs_open.
  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Drive a little deeper to exercise directory enumeration of whichever
    // opener won detection.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n && i < 64; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
    fs->close(fs);
  }

  img->close(img);
  return 0;
}