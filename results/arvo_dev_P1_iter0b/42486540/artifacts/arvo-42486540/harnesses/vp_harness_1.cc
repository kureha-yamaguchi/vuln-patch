#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// This harness probes the root cause behind the heap-buffer-overflow in
// hfs_cat_traverse (tsk/fs/hfs.c:839): the function allocates a node buffer of
// size `nodesize` (taken from catalog_header.nodesize, from untrusted on-disk
// data) and then indexes into it based on record offsets / record counts read
// from the node itself. When those on-disk fields are inconsistent with the
// allocated nodesize, reads run off the end of the buffer.
//
// hfs_cat_traverse is internal; the public route in is tsk_fs_open_img ->
// hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse. The reference harness
// only drives the generic open+fls path; here we anchor on the same
// bytes->mem_img mapping (so the recorded PoC stays valid) and then diverge by
// forcing the HFS opener directly and by re-driving the parsed HFS state
// through additional metadata/directory call paths that also reach
// hfs_cat_traverse (hfs_dir_open_meta, hfs_cat_get_record_offset via
// path2inum / file_open_meta).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Mode selector: use a byte from the input to vary the entry path /
  // offset. This lets mutations of the PoC exercise sibling call paths while
  // keeping the primary (offset 0, HFS detect) path reachable from the
  // original seed.
  uint8_t mode = data[0];

  // Primary anchor path: explicitly force the HFS opener. This mirrors the
  // crash stack (tsk_fs_open_img_decrypt -> hfs_open -> hfs_find_highest_inum
  // -> hfs_cat_traverse) more directly than TSK_FS_TYPE_DETECT, and keeps the
  // same (data,size) -> mem_img mapping the PoC was shaped for.
  TSK_FS_TYPE_ENUM ftype;
  switch (mode & 0x03) {
    case 0:
      ftype = TSK_FS_TYPE_HFS_DETECT;
      break;
    case 1:
      ftype = TSK_FS_TYPE_HFS;
      break;
    case 2:
      ftype = TSK_FS_TYPE_DETECT;
      break;
    default:
      ftype = TSK_FS_TYPE_HFS_DETECT;
      break;
  }

  TSK_OFF_T offset = 0;

  TSK_FS_INFO *fs = tsk_fs_open_img(img, offset, ftype);
  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // At this point hfs_open has already run hfs_find_highest_inum ->
  // hfs_cat_traverse. Now re-drive the parsed HFS state through other call
  // paths that also traverse the catalog B-tree, exercising the same
  // nodesize/record-offset trust assumptions along different code:

  // 1) Directory enumeration of the root: hfs_dir_open_meta -> catalog walk.
  {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, fs->root_inum);
    if (dir != nullptr) {
      size_t n = tsk_fs_dir_getsize(dir);
      // Bound the iteration so we don't spin on pathologically large counts.
      if (n > 4096)
        n = 4096;
      for (size_t i = 0; i < n; ++i) {
        TSK_FS_FILE *f = tsk_fs_dir_get(dir, i);
        if (f != nullptr)
          tsk_fs_file_close(f);
      }
      tsk_fs_dir_close(dir);
    }
  }

  // 2) Metadata lookup by inode: reaches hfs catalog record-offset resolution
  //    (hfs_cat_get_record_offset -> hfs_cat_traverse style lookups).
  {
    // Derive a candidate inode from the input so mutations explore the key
    // space, plus always try root_inum.
    TSK_INUM_T cand = fs->root_inum;
    if (size >= 9) {
      TSK_INUM_T v = 0;
      for (int i = 0; i < 8; ++i)
        v = (v << 8) | (TSK_INUM_T)data[1 + i];
      cand = v;
    }

    // Clamp to the valid inum range the filesystem advertises.
    if (cand < fs->first_inum || cand > fs->last_inum)
      cand = fs->root_inum;

    TSK_FS_FILE *f = tsk_fs_file_open_meta(fs, nullptr, cand);
    if (f != nullptr)
      tsk_fs_file_close(f);

    // Also hit the "highest" inum, which is exactly what
    // hfs_find_highest_inum computed from the (possibly corrupt) catalog.
    TSK_FS_FILE *fl = tsk_fs_file_open_meta(fs, nullptr, fs->last_inum);
    if (fl != nullptr)
      tsk_fs_file_close(fl);
  }

  // 3) Path resolution: tsk_fs_path2inum -> catalog traversal with key
  //    comparison (hfs_cat_get_record_offset). Build a NUL-terminated path
  //    from the trailing input bytes.
  {
    char path[256];
    size_t plen = 0;
    if (size > 16) {
      size_t avail = size - 16;
      if (avail > sizeof(path) - 1)
        avail = sizeof(path) - 1;
      for (size_t i = 0; i < avail; ++i) {
        unsigned char c = data[16 + i];
        // Keep it a plausible path string.
        if (c == 0)
          c = '_';
        path[plen++] = (char)c;
      }
    }
    path[plen] = '\0';

    TSK_INUM_T result = 0;
    (void)tsk_fs_path2inum(fs, plen ? path : "/", &result, nullptr);
  }

  // 4) The reference-harness recursive walk, kept as one more consumer of the
  //    traversed catalog (depends on the same under-trusted node layout).
  (void)tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
                   TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

  fs->close(fs);
  img->close(img);
  return 0;
}