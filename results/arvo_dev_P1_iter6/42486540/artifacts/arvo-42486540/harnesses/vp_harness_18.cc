#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// H3: reach hfs_find_highest_inum -> hfs_cat_traverse via the anchor path
// (tsk_fs_open_img -> tsk_fs_open_img_decrypt -> hfs_open), using EXACTLY the
// reference harness's byte-to-API mapping: the whole (data,size) buffer is the
// raw image, opened in autodetect mode at offset 0.
//
// New route vs the accepted set: after the anchored open succeeds, drive the
// same parsed HFS state through hfs_find_highest_inum's sibling consumers that
// also traverse the catalog B-tree -- tsk_fs_file_open_meta on the volume's
// root inum and attribute enumeration -- rather than the fls / dir-walk calls
// the earlier harnesses make.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness byte-to-API mapping EXACTLY: whole buffer is the
  // image, autodetect FS type, offset 0.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  TSK_FS_INFO *fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_DETECT);
  if (fs != nullptr) {
    // Explore around the anchor: exercise metadata-open paths that re-enter the
    // catalog B-tree traversal differently than fls does.

    // root_inum was computed during hfs_open (via hfs_find_highest_inum etc.).
    TSK_FS_FILE *root = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (root != nullptr) {
      int nattr = tsk_fs_file_attr_getsize(root);
      for (int i = 0; i < nattr; ++i) {
        const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(root, i);
        (void)attr;
      }
      tsk_fs_file_close(root);
    }

    // Also drive the catalog traversal through a range of metadata addresses
    // bounded by what the (attacker-controlled) header produced, so the
    // trusted-header node arithmetic in hfs_cat_traverse is re-entered along a
    // different caller boundary than hfs_find_highest_inum.
    TSK_INUM_T first = fs->first_inum;
    TSK_INUM_T last = fs->last_inum;
    if (last >= first) {
      TSK_INUM_T span = last - first;
      if (span > 8)
        span = 8;
      for (TSK_INUM_T k = 0; k <= span; ++k) {
        TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, first + k);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}