#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Root cause under analysis:
//   hfs_cat_traverse() reads a b-tree node of size `nodesize` (from the
//   catalog header) into a heap buffer of exactly `nodesize` bytes, then walks
//   per-record offsets stored at the tail of the node. Those offsets, record
//   keys, and the recursion into child nodes are driven straight from the
//   on-disk (fuzzed) image contents with insufficient bounds checks relative to
//   the allocation. The original crash was a 1-byte heap READ overflow inside
//   this traversal, reached via hfs_find_highest_inum() during hfs_open().
//
// This harness drives the most DIRECT route into that region: feed the fuzzed
// bytes as a raw HFS image and open it explicitly as HFS. hfs_open() calls
// hfs_find_highest_inum() -> hfs_cat_traverse() unconditionally, so simply
// opening an HFS volume walks the catalog b-tree. Keeping the exact PoC
// bytes-to-API mapping of the reference harness (raw bytes -> mem_open image)
// makes the recorded PoC a valid seed.
//
// Divergence from the reference harness:
//   - open explicitly as HFS (TSK_FS_TYPE_HFS_DETECT) rather than a generic
//     FSTYPE, taking the direct hfs_open() path every call;
//   - after a successful open, exercise the catalog b-tree traversal again
//     from a different angle (directory-open on the root inum -> hfs_dir_open_meta
//     -> hfs_cat_traverse, a sibling caller of the same traversal), re-entering
//     the same vulnerable code through a second route in the same process.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Direct route into hfs_open() -> hfs_find_highest_inum() -> hfs_cat_traverse().
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // Second route into the same catalog b-tree traversal:
    // opening a directory by inum walks the catalog via hfs_dir_open_meta()
    // -> hfs_cat_traverse(), a sibling caller of the vulnerable function.
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      // Touch entries to force record decoding where relevant.
      size_t n = tsk_fs_dir_getsize(dir);
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }

    // Also drive a metadata-file open on the root inum, another path that
    // resolves catalog records through the same b-tree machinery.
    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, fs->root_inum);
    if (file != nullptr)
      tsk_fs_file_close(file);

    fs->close(fs);
  }

  img->close(img);
  return 0;
}