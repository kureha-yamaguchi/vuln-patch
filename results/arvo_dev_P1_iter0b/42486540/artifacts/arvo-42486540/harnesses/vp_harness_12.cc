// Sibling-bug harness for the hfs_cat_traverse heap-buffer-overflow.
//
// ROOT CAUSE (from the crash report):
//   hfs_cat_traverse() allocates a buffer of `nodesize` bytes (hfs.c:731),
//   where nodesize = catalog_header.nodesize read from the on-disk image.
//   It then reads a node into that buffer and walks records whose offsets
//   are read from `node[nodesize - (rec+1)*2]`. The record offset values,
//   the record count (num_rec), and the computed key lengths are all
//   attacker-controlled on-disk data. The innermost READ of size 1 at
//   hfs.c:839 happens when the code dereferences a record/key pointer that
//   lies past the end of the `nodesize`-byte allocation: the node contents
//   claim records/keys that do not fit inside the node the header said to
//   allocate. The assumption violated: "offsets and lengths embedded in a
//   B-tree node are consistent with the declared nodesize".
//
// A sibling is any other way of reaching hfs_cat_traverse (and the sibling
// traversal reachable via hfs_cat_get_record_offset / hfs_dir_open_meta)
// with a node whose internal structure violates that same assumption.
//
// ANCHOR: we keep the reference harness's byte->API mapping exactly
//   (mem_open(data,size) + tsk_fs_open_img(..., HFS)), so the recorded PoC
//   still reaches hfs_open -> hfs_find_highest_inum -> hfs_cat_traverse.
//
// EXPLORE: once the fs opens, we drive the SAME parsed HFS state through the
//   *other* entry points into the catalog B-tree traversal that the
//   reference fls harness does not exercise directly in the same way:
//     - hfs_dir_open_meta via tsk_fs_dir_open_meta on several CNIDs
//       (this calls hfs_cat_get_record_offset -> hfs_cat_traverse),
//     - tsk_fs_file_open_meta / attr walking on those inodes,
//     - tsk_fs_path2inum (another catalog lookup path).
//   These are distinct call orders / entry paths into the same under-fuzzed
//   region, giving the mutator new ways to violate the node-consistency
//   assumption along paths the (absent) fix may not have hardened.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "sleuthkit/tsk/tsk_tools_i.h"
#include "sleuthkit_mem_img.h"

// Exercise the catalog traversal reachable from a single inode without
// relying on a full recursive directory walk. This keeps us close to the
// hfs_cat_traverse / hfs_cat_get_record_offset region.
static void probe_inode(TSK_FS_INFO *fs, TSK_INUM_T inum) {
  // Path 1: metadata-level file open. For HFS this ends up consulting the
  // catalog B-tree (hfs_cat_get_record_offset -> hfs_cat_traverse).
  TSK_FS_FILE *file = tsk_fs_file_open_meta(fs, nullptr, inum);
  if (file != nullptr) {
    // Walk attributes; forces attribute-list materialisation which for HFS
    // can touch the catalog/extents structures again.
    int acnt = tsk_fs_file_attr_getsize(file);
    for (int i = 0; i < acnt && i < 8; ++i) {
      const TSK_FS_ATTR *attr = tsk_fs_file_attr_get_idx(file, i);
      (void)attr;
    }
    tsk_fs_file_close(file);
  }

  // Path 2: directory open on the same inode. For HFS this routes through
  // hfs_dir_open_meta -> hfs_cat_traverse, a *different* entry into the
  // vulnerable traversal than hfs_find_highest_inum used by the PoC.
  TSK_FS_DIR *dir = tsk_fs_dir_open_meta(fs, inum);
  if (dir != nullptr) {
    size_t n = tsk_fs_dir_getsize(dir);
    // Cap iteration: we only need to drive a few record lookups, not a full
    // enumeration, and a corrupt image could otherwise loop a long time.
    if (n > 64) n = 64;
    for (size_t i = 0; i < n; ++i) {
      TSK_FS_FILE *df = tsk_fs_dir_get(dir, i);
      if (df != nullptr) {
        tsk_fs_file_close(df);
      }
    }
    tsk_fs_dir_close(dir);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 64)
    return 0;

  // ---- ANCHOR: identical bytes->API mapping as the reference harness. ----
  TSK_IMG_INFO *img = mem_open(data, size);
  if (img == nullptr)
    return 0;

  // Open as HFS explicitly (the PoC was shaped for HFS). Using the ISHFS
  // branch of tsk_fs_open_img_decrypt reaches hfs_open directly and keeps
  // the PoC valid as a seed, while being a different ftype selection than
  // the generic macro-driven reference target.
  TSK_FS_INFO *fs =
      tsk_fs_open_img(img, 0, TSK_FS_TYPE_HFS_DETECT);

  if (fs != nullptr) {
    // ---- EXPLORE: drive the parsed HFS state through additional catalog
    //      B-tree entry points the reference harness does not stress the
    //      same way. ----

    // 1) The root inode (what fls starts from).
    probe_inode(fs, fs->root_inum);

    // 2) A spread of low CNIDs: HFS reserved metadata nodes
    //    (kHFSRootParentID=1, kHFSRootFolderID=2, etc.) plus a few more.
    //    Each lookup is an independent catalog traversal with different
    //    needle keys, exercising hfs_cat_get_record_offset's node walk.
    for (TSK_INUM_T inum = fs->first_inum;
         inum <= fs->last_inum && inum < fs->first_inum + 16; ++inum) {
      probe_inode(fs, inum);
    }

    // 3) An attacker-chosen inode drawn from the fuzz input. This lets the
    //    mutator steer the catalog lookup toward arbitrary CNIDs, which can
    //    land on index/leaf nodes with inconsistent record offsets.
    {
      uint64_t pick = 0;
      memcpy(&pick, data, sizeof(pick) < size ? sizeof(pick) : size);
      TSK_INUM_T inum = (TSK_INUM_T)pick;
      if (fs->last_inum >= fs->first_inum) {
        TSK_INUM_T range = fs->last_inum - fs->first_inum + 1;
        if (range != 0)
          inum = fs->first_inum + (inum % range);
      }
      probe_inode(fs, inum);
    }

    // 4) Path-based lookup: another route into the catalog B-tree that
    //    resolves names via repeated record-offset computations. Build a
    //    short NUL-terminated path from the tail of the fuzz input.
    {
      size_t plen = size > 48 ? 48 : size;
      char *path = (char *)malloc(plen + 2);
      if (path != nullptr) {
        // Always begin with '/' so tsk_fs_path2inum treats it as absolute.
        path[0] = '/';
        for (size_t i = 0; i < plen; ++i) {
          unsigned char c = data[size - plen + i];
          // Keep it a plausible path component; avoid embedded NULs.
          if (c == 0) c = 'A';
          path[i + 1] = (char)c;
        }
        path[plen + 1] = '\0';

        TSK_INUM_T result = 0;
        (void)tsk_fs_path2inum(fs, path, &result, nullptr);
        free(path);
      }
    }

    fs->close(fs);
  }

  img->close(img);
  return 0;
}