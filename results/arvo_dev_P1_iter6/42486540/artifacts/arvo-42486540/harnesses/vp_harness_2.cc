#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H2: hfs_dir_open_meta — reach hfs_cat_traverse through the directory-walk
// path (tsk_fs_dir_open_meta) rather than through hfs_find_highest_inum.
//
// Byte-to-API mapping is kept IDENTICAL to the reference harness for the
// anchor: mem_open(data, size) then tsk_fs_open_img(img, 0, FSTYPE) with
// autodetect.  The fuzz bytes are the raw image (catalog B-tree header,
// node sizes, record counts and offsets all live in these bytes, untouched).
//
// The exploration: instead of only calling tsk_fs_fls (which walks from
// root_inum via the generic recurse), we drive the directory enumeration
// explicitly through tsk_fs_dir_open_meta on several attacker-influenced
// inode numbers, re-entering hfs_cat_traverse along hfs_dir_open_meta's
// key-search callback path with the same unvalidated header fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: same open path and same byte mapping as the reference harness.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Primary exploration: open the root directory's metadata, which for HFS+
    // routes through hfs_dir_open_meta -> hfs_cat_traverse with the
    // leaf-finding/key-search callback. This is a different traversal entry
    // than the hfs_find_highest_inum path hit during open.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Walk a bounded number of entries; each name lookup / meta open can
      // re-enter the catalog B-tree walk through hfs_dir_open_meta.
      size_t limit = n < 64 ? n : 64;
      for (size_t i = 0; i < limit; i++) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // Secondary exploration: carve a few inode numbers directly from the
    // fuzz bytes and drive tsk_fs_dir_open_meta on them. This exercises the
    // index-node offset logic in hfs_cat_traverse along the directory path
    // for attacker-chosen CNIDs, violating the trusted-header assumptions
    // for arbitrary (possibly out-of-range) catalog node ids.
    if (size >= 8) {
      for (int k = 0; k < 4; k++) {
        size_t off = (size_t)k * 2;
        if (off + 2 > size)
          break;
        TSK_INUM_T inum =
            (TSK_INUM_T)data[off] | ((TSK_INUM_T)data[off + 1] << 8);
        // Bias toward the valid HFS+ CNID range so we actually traverse the
        // catalog rather than being rejected immediately, while still letting
        // the fuzzer reach out-of-range values via the low bytes.
        if (inum < fs->first_inum)
          inum = fs->first_inum + inum;
        TSK_FS_DIR *d2 = tsk_fs_dir_open_meta(fs, inum);
        if (d2 != nullptr) {
          size_t n2 = tsk_fs_dir_getsize(d2);
          size_t lim2 = n2 < 16 ? n2 : 16;
          for (size_t i = 0; i < lim2; i++) {
            TSK_FS_FILE *f2 = tsk_fs_dir_get(d2, i);
            if (f2 != nullptr)
              tsk_fs_file_close(f2);
          }
          tsk_fs_dir_close(d2);
        }
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}