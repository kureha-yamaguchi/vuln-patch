// H2: drive hfs_cat_get_record_offset -> hfs_cat_traverse via catalog lookups.
//
// Anchor: keep the reference harness's bytes-to-API mapping exactly --
//   img = mem_open(data, size); fs = tsk_fs_open_img(img, 0, HFS_DETECT);
// so the recorded PoC still lands in hfs_open -> hfs_find_highest_inum ->
// hfs_cat_traverse unchanged.
//
// Explore: once the HFS+ volume opens successfully, instead of (only) the
// generic fls walk, we deliberately exercise the *other* caller of
// hfs_cat_traverse -- hfs_cat_get_record_offset -- which is reached through
// catalog metadata lookups.  We do that by opening metadata inodes
// (tsk_fs_file_open_meta) across a fuzz-controlled range of CNIDs and by
// opening directories as metadata (tsk_fs_dir_open_meta), both of which funnel
// into catalog B-tree traversal / record-offset arithmetic on the same
// unvalidated per-node offset array and key-length fields.
//
// The CNIDs and the directory inode we probe are carved from the fuzz bytes
// and given the full range (not clamped), so the fuzzer can steer which
// catalog nodes/records are consulted -- a different route into the same
// unchecked nodesize/offset assumption than the PoC's highest-inum scan.

#include <stddef.h>
#include <stdint.h>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  TSK_IMG_INFO *img;
  TSK_FS_INFO *fs;

  // Same image construction as the reference harness: no re-encoding, the whole
  // buffer is the HFS+ volume. This keeps the PoC a valid seed.
  img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Same opener, same offset, same detect type -> hfs_open -> catalog setup.
  fs = tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);
  if (fs == nullptr) {
    img->close(img);
    return 0;
  }

  // Carve controlling values from the tail of the input so mutations steer the
  // catalog lookups without disturbing the volume/catalog header bytes that
  // make hfs_open succeed. Give the fuzzer the full 32-bit range of CNIDs.
  const uint8_t *p = data;
  size_t n = size;

  uint64_t seed0 = 0, seed1 = 0, seed2 = 0;
  if (n >= 12) {
    const uint8_t *q = p + n - 12;
    seed0 = (uint32_t)q[0] | ((uint32_t)q[1] << 8) |
            ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24);
    seed1 = (uint32_t)q[4] | ((uint32_t)q[5] << 8) |
            ((uint32_t)q[6] << 16) | ((uint32_t)q[7] << 24);
    seed2 = (uint32_t)q[8] | ((uint32_t)q[9] << 8) |
            ((uint32_t)q[10] << 16) | ((uint32_t)q[11] << 24);
  } else if (n > 0) {
    seed0 = p[0];
    seed1 = p[n - 1];
    seed2 = p[n / 2];
  }

  // Route 1: metadata-inode opens.  tsk_fs_file_open_meta on an HFS+ volume
  // performs catalog lookups keyed by CNID, driving
  // hfs_cat_get_record_offset -> hfs_cat_traverse over attacker-shaped nodes.
  // Probe a spread of CNIDs: the fuzz-chosen one, its neighbours, and a few
  // structurally interesting values (root, metadata dirs, high CNIDs).
  TSK_INUM_T cnids[8];
  cnids[0] = (TSK_INUM_T)(uint32_t)seed0;
  cnids[1] = (TSK_INUM_T)(uint32_t)(seed0 + 1);
  cnids[2] = (TSK_INUM_T)(uint32_t)seed1;
  cnids[3] = (TSK_INUM_T)(uint32_t)seed2;
  cnids[4] = fs->root_inum;
  cnids[5] = fs->first_inum;
  cnids[6] = fs->last_inum;
  cnids[7] = (TSK_INUM_T)0xffffffffu;

  for (int i = 0; i < 8; ++i) {
    TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, cnids[i]);
    if (file != nullptr) {
      // Touch attributes to force catalog-resident data to be consulted.
      int nattr = tsk_fs_file_attr_getsize(file);
      for (int a = 0; a < nattr && a < 4; ++a) {
        const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(file, a);
        (void)attr;
      }
      tsk_fs_file_close(file);
    }
  }

  // Route 2: directory enumeration by metadata address.  tsk_fs_dir_open_meta
  // dispatches to hfs_dir_open_meta which calls hfs_cat_traverse directly with
  // its own callback -- the same record-offset / key-length arithmetic on the
  // same node buffer.  Drive it with a fuzz-chosen inode plus the root dir.
  TSK_INUM_T dir_addrs[2];
  dir_addrs[0] = fs->root_inum;
  dir_addrs[1] = (TSK_INUM_T)(uint32_t)seed1;

  for (int i = 0; i < 2; ++i) {
    TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, dir_addrs[i]);
    if (dir != nullptr) {
      size_t count = tsk_fs_dir_getsize(dir);
      if (count > 256)
        count = 256;
      for (size_t j = 0; j < count; ++j) {
        TSK_FS_FILE *df = tsk_fs_dir_get(dir, j);
        if (df != nullptr)
          tsk_fs_file_close(df);
      }
      tsk_fs_dir_close(dir);
    }
  }

  // Also run the generic recursive walk the reference harness uses, to keep the
  // original highest-inum / full-catalog path alive as part of the same input.
  tsk_fs_fls(fs, TSK_FS_FLS_FULL, fs->root_inum,
             TSK_FS_DIR_WALK_FLAG_RECURSE, nullptr, 0);

  fs->close(fs);
  img->close(img);
  return 0;
}