#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H2: hfs_dir_open_meta — reach hfs_cat_traverse via the directory-walk
// path instead of (or in addition to) the hfs_find_highest_inum path the
// recorded PoC takes during hfs_open.
//
// Byte-to-API mapping is kept IDENTICAL to the reference harness for the
// primary open: mem_open(data, size) then tsk_fs_open_img(img, 0, DETECT).
// The PoC bytes crash during open() via hfs_find_highest_inum exactly as in
// the reference harness; the extra directory-walk calls below give the
// fuzzer a second, different route into hfs_cat_traverse for sibling bugs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Same construction and offset/type as the reference harness so the
  // recorded PoC drives hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse
  // unchanged. Autodetect reaches hfs_open the same way.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // EXPLORE: drive the already-parsed catalog B-tree state through the
    // directory-walk entry point, which re-enters hfs_cat_traverse with the
    // leaf-finding callback (hfs_dir_open_meta). This exercises the same
    // unvalidated nodesize/record-offset arithmetic on a different traversal.

    // Open the root directory's metadata directly.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr) {
          // Re-enter the metadata path per child, which can walk the
          // catalog B-tree again.
          if (f->meta != nullptr) {
            tsk_fs_file_attr_getsize(f);
          }
          tsk_fs_file_close(f);
        }
      }
      tsk_fs_dir_close(dir);
    }

    // A second, generic directory walk also funnels through
    // hfs_dir_open_meta -> hfs_cat_traverse, mirroring the reference target
    // but reached here after the explicit dir_open_meta probe above.
    tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
               TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}