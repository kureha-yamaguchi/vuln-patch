#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// New route into the hfs_cat_traverse region:
//
// The accepted harnesses reach hfs_cat_traverse through hfs_open's call to
// hfs_find_highest_inum (during fs open), and through tsk_fs_fls /
// tsk_fs_path2inum. This harness instead drives the SAME parsed HFS state
// through hfs_dir_open_meta via the public tsk_fs_dir_open_meta() entry
// point, which the static call graph shows also calls hfs_cat_traverse (via
// hfs_cat_get_record_offset). That is a distinct path into the same
// under-fuzzed region: a catalog B-tree traversal keyed on a specific CNID
// (directory inode) rather than the "find highest inum" right-edge walk.
//
// We also exercise tsk_fs_dir_open_meta repeatedly across several inode
// numbers carved from the input, so mutations of the PoC explore different
// catalog keys and node offsets feeding hfs_cat_get_record_offset ->
// hfs_cat_traverse.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Same bytes-to-API mapping as the reference harness: raw image bytes.
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Anchor: open the HFS filesystem. The PoC crashes inside hfs_open's
  // hfs_find_highest_inum -> hfs_cat_traverse on the vulnerable build, so on
  // that build execution stops here with the known crash. On the fixed build
  // this returns and we take the new route below.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // New route: drive catalog traversal via directory meta opens. Each of
    // these flows through hfs_dir_open_meta -> hfs_cat_get_record_offset ->
    // hfs_cat_traverse, a path not taken by the accepted harnesses.

    // First the root directory inode, then a few inode numbers carved from
    // the fuzz input so mutations steer the catalog key.
    TSK_INUM_T inums[5];
    inums[0] = fs->root_inum;

    unsigned n = 1;
    size_t p = 0;
    while (n < 5 && p + 4 <= size) {
      uint32_t v = (uint32_t)data[p] | ((uint32_t)data[p + 1] << 8) |
                   ((uint32_t)data[p + 2] << 16) |
                   ((uint32_t)data[p + 3] << 24);
      inums[n++] = (TSK_INUM_T)v;
      p += 4;
    }

    for (unsigned i = 0; i < n; ++i) {
      TSK_INUM_T addr = inums[i];
      // Keep inode addresses within the declared valid range so the library
      // does not reject them before reaching the catalog traversal.
      if (addr < fs->first_inum || addr > fs->last_inum)
        continue;

      TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, addr);
      if (dir != nullptr) {
        // Walk the entries to force the catalog lookups to complete.
        size_t cnt = tsk_fs_dir_getsize(dir);
        for (size_t j = 0; j < cnt; ++j) {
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